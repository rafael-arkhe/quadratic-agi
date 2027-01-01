"""Adaptadores de cliente Python puro S1/S3 para os contratos AGIEVM (Stages 0 a 3)."""

from __future__ import annotations

import ipaddress
import socket
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

import requests
from eth_abi import decode as abi_decode
from web3 import Web3
from web3.contract import Contract
from web3.types import TxParams

from agievm_client.abis import load_abi
from agievm_client.constants import (
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    ActionType,
    EnvelopeVerdict,
    EpQuorumRiskTier,
    ReasonCodes,
    SeamS6Verdict,
    _decode_strict_hex,
    decode_reason_code,
)
from agievm_client.crypto import (
    compute_message_hash,
    compute_request_v2_message_hash,
    compute_signed_veto_digest,
    compute_signer_key,
    compute_skill_bound_message_hash,
    compute_typed_message_hash,
    sign_message_hash,
)
from agievm_client.errors import AgievmContractError, classify_rpc_exception

_EXECUTE_ACTION_8_SIG = "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
_EXECUTE_ACTION_SKILL_SIG = (
    "executeAction(bytes32,bytes32,uint256,bytes,bytes32,bytes32,bytes,bytes,bytes32)"
)
_COMPUTE_MSG_HASH_5_SIG = "computeMessageHash(bytes32,bytes32,uint256,bytes,uint64)"
_COMPUTE_MSG_HASH_6_SIG = "computeMessageHash(bytes32,bytes32,uint256,bytes,bytes32,bytes32)"


def _to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def _from_hex(value: str | bytes) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    cleaned = value[2:] if value.startswith(("0x", "0X")) else value
    return _decode_strict_hex(cleaned, allow_empty=True, field_name="hex")


_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)
_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool,
    allow_loopback: bool = True,
) -> bool:
    """Valida um endereço IP em O(1) contra IMDS, link-local, RFC1918, CGNAT, ULA e reservados."""
    effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if effective_ip.is_loopback:
        if not allow_loopback:
            raise ValueError(
                f"FAIL_CLOSED: endereço loopback bloqueado por política SSRF/DNS rebinding ({effective_ip})."
            )
        return True
    if (
        effective_ip in _BLOCKED_METADATA_IPS
        or effective_ip.is_link_local
        or effective_ip.is_unspecified
        or effective_ip.is_multicast
        or effective_ip.is_reserved
    ):
        raise ValueError(
            f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/metadata/reservado ({effective_ip})."
        )
    if not allow_private_ips:
        is_cgnat = (
            isinstance(effective_ip, ipaddress.IPv4Address) and effective_ip in _CGNAT_NETWORK
        )
        is_ula = isinstance(effective_ip, ipaddress.IPv6Address) and effective_ip in _ULA_NETWORK
        if effective_ip.is_private or is_cgnat or is_ula or not effective_ip.is_global:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP privado/CGNAT/ULA bloqueado por política SSRF ({effective_ip})."
            )
    return False


def validate_rpc_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida URL JSON-RPC em modo fail-closed contra SSRF, IMDS, IPs privados, DNS rebinding e HTTP inseguro."""
    if not isinstance(url, str):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve ser string válida.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC contém caracteres de controle inválidos.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC vazia ou com espaços inválidos.")
    if "\\" in cleaned:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter barra invertida.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter credenciais embutidas.")
    if not parsed.hostname:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC sem hostname válido.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("FAIL_CLOSED: porta inválida na URL JSON-RPC.") from exc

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
        if resolve_dns:
            effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
            try:
                addrinfos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(
                    f"FAIL_CLOSED: falha na resolução DNS do host '{host}': {exc}"
                ) from exc
            if not addrinfos:
                raise ValueError(
                    f"FAIL_CLOSED: resolução DNS do host '{host}' não retornou endereços."
                )
            for _family, _socktype, _proto, _canonname, sockaddr in addrinfos:
                raw_ip = str(sockaddr[0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(raw_ip)
                except ValueError as exc:
                    raise ValueError(
                        f"FAIL_CLOSED: endereço IP inválido na resolução DNS de '{host}': {raw_ip!r}"
                    ) from exc
                _validate_ip_address(
                    resolved_ip,
                    allow_private_ips=allow_private_ips,
                    allow_loopback=is_loopback,
                )
    else:
        is_loopback = _validate_ip_address(
            ip_obj,
            allow_private_ips=allow_private_ips,
            allow_loopback=True,
        )

    if parsed.scheme == "http" and (not is_loopback or not allow_loopback_http):
        raise ValueError(
            "FAIL_CLOSED: URL JSON-RPC não-loopback exige esquema https://."
            if not is_loopback
            else "FAIL_CLOSED: HTTP em loopback desabilitado (exige https://)."
        )
    return cleaned


@dataclass(frozen=True)
class RpcResiliencePolicy:
    """Política unificada de resiliência RPC para leitura e envio no `agievm-client`.

    Aplica retry com backoff exponencial apenas em falhas transitórias
    (`ConnectionError`, `TimeoutError`, HTTP 429/5xx) e alterna entre
    `fallback_rpc_urls`, preservando estritamente rejeições determinísticas
    `REJECTED_*` em modo fail-closed (zero retries).
    """

    timeout_seconds: float = 5.0
    max_retries: int = 3
    backoff_seconds: float = 1.0
    fallback_rpc_urls: tuple[str, ...] = ()
    allow_loopback_http: bool = True
    allow_private_ips: bool = False
    resolve_dns: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.timeout_seconds, bool) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if isinstance(self.backoff_seconds, bool) or self.backoff_seconds < 0:
            raise ValueError("backoff_seconds deve ser >= 0.")
        if not isinstance(self.allow_loopback_http, bool):
            raise ValueError("allow_loopback_http deve ser booleano.")
        if not isinstance(self.allow_private_ips, bool):
            raise ValueError("allow_private_ips deve ser booleano.")
        if not isinstance(self.resolve_dns, bool):
            raise ValueError("resolve_dns deve ser booleano.")
        normalized: list[str] = []
        for url in self.fallback_rpc_urls:
            if not isinstance(url, str):
                raise ValueError("fallback_rpc_urls deve conter apenas strings de URL.")
            cleaned = url.strip()
            if not cleaned:
                continue
            validated = validate_rpc_url(
                cleaned,
                allow_loopback_http=self.allow_loopback_http,
                allow_private_ips=self.allow_private_ips,
                resolve_dns=self.resolve_dns,
            )
            if validated not in normalized:
                normalized.append(validated)
        object.__setattr__(self, "fallback_rpc_urls", tuple(normalized))

    def build_web3(self, rpc_url: str) -> Web3:
        """Constrói uma instância `Web3` com `HTTPProvider` endurecido (SSRF, sem 3xx e sem proxy de ambiente)."""
        validated_url = validate_rpc_url(
            rpc_url,
            allow_loopback_http=self.allow_loopback_http,
            allow_private_ips=self.allow_private_ips,
            resolve_dns=self.resolve_dns,
        )
        session = requests.Session()
        session.trust_env = False
        request_kwargs: dict[str, Any] = {
            "timeout": self.timeout_seconds,
            "allow_redirects": False,
        }
        try:
            provider = Web3.HTTPProvider(
                validated_url,
                request_kwargs=request_kwargs,
                session=session,
                exception_retry_configuration=None,
            )
        except TypeError:
            provider = Web3.HTTPProvider(
                validated_url,
                request_kwargs=request_kwargs,
                session=session,
            )
        return Web3(provider)


_T = TypeVar("_T")
_NON_RETRYABLE_TOKENS: tuple[str, ...] = (
    "REJECTED_",
    "SAFETY_VETO",
    "WARDEN_HOLD",
    "G_FAIL",
)
_NON_RETRYABLE_CLASS_NAMES: frozenset[str] = frozenset(
    {
        "ContractLogicError",
        "ContractCustomError",
        "ContractPanicError",
        "BadFunctionCallOutput",
    }
)


def _iter_exception_chain(exc: BaseException) -> Iterator[BaseException]:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ if current.__cause__ is not None else current.__context__


def _is_transient_rpc_error(exc: BaseException) -> bool:
    """Retorna `True` apenas para falhas transitórias (`ConnectionError`, `TimeoutError`, HTTP 429/5xx).

    Rejeições determinísticas `REJECTED_*`, `SAFETY_VETO`, `WARDEN_HOLD`, `G_FAIL`
    e erros lógicos de contrato (`AgievmContractError`) nunca são retentados.
    """
    chain = list(_iter_exception_chain(exc))
    for item in chain:
        if isinstance(item, AgievmContractError):
            return False
        if type(item).__name__ in _NON_RETRYABLE_CLASS_NAMES:
            return False
        reason_name = getattr(item, "reason_name", None)
        if isinstance(reason_name, str) and any(
            token in reason_name.upper() for token in _NON_RETRYABLE_TOKENS
        ):
            return False
        upper_msg = str(item).upper()
        if any(token in upper_msg for token in _NON_RETRYABLE_TOKENS):
            return False

    for item in chain:
        if isinstance(item, requests.exceptions.HTTPError):
            response = item.response
            status = getattr(response, "status_code", None) if response is not None else None
            if isinstance(status, int):
                return status == 429 or 500 <= status < 600
            return False
        if isinstance(item, urllib.error.HTTPError):
            status = getattr(item, "code", None)
            if isinstance(status, int):
                return status == 429 or 500 <= status < 600
            return False
        if isinstance(
            item,
            (
                ConnectionError,
                TimeoutError,
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
            ),
        ):
            return True

    return False


class _RpcExecutor:
    """Executor interno de retry exponencial e failover multi-RPC sob `RpcResiliencePolicy`."""

    def __init__(
        self,
        primary_w3: Web3,
        policy: RpcResiliencePolicy | None = None,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.primary_w3 = primary_w3
        self.policy = policy if policy is not None else RpcResiliencePolicy()
        self.sleep_fn = sleep_fn
        self._endpoints: list[Web3] = self._build_endpoints()
        self._active_index: int = 0
        self._contract_cache: dict[tuple[int, str, str], Contract] = {}

    def _build_endpoints(self) -> list[Web3]:
        endpoints: list[Web3] = [self.primary_w3]
        primary_uri = getattr(getattr(self.primary_w3, "provider", None), "endpoint_uri", None)
        primary_normalized = primary_uri.strip() if isinstance(primary_uri, str) else None
        for fallback_url in self.policy.fallback_rpc_urls:
            if primary_normalized is not None and fallback_url == primary_normalized:
                continue
            endpoints.append(self.policy.build_web3(fallback_url))
        return endpoints

    def contract_for(
        self,
        w3: Web3,
        *,
        primary_contract: Contract,
        address: str,
        abi_name: str,
    ) -> Contract:
        if w3 is self.primary_w3:
            return primary_contract
        key = (id(w3), address, abi_name)
        cached = self._contract_cache.get(key)
        if cached is None:
            cached = w3.eth.contract(address=address, abi=load_abi(abi_name))
            self._contract_cache[key] = cached
        return cached

    def execute(self, fn: Callable[[Web3], _T]) -> _T:
        max_retries = self.policy.max_retries
        num_endpoints = len(self._endpoints)
        for attempt in range(max_retries + 1):
            endpoint_idx = (self._active_index + attempt) % num_endpoints
            w3_candidate = self._endpoints[endpoint_idx]
            try:
                result = fn(w3_candidate)
            except Exception as exc:
                if attempt >= max_retries or not _is_transient_rpc_error(exc):
                    raise
                delay = self.policy.backoff_seconds * (2**attempt)
                if delay > 0:
                    self.sleep_fn(delay)
            else:
                self._active_index = endpoint_idx
                return result
        raise AssertionError("unreachable")


@dataclass(frozen=True)
class ChatAnswer:
    """Resposta canônica `IChatModel.Answer(bytes read, bytes reply, bytes32 seed)`."""

    read: bytes
    reply: bytes
    seed: bytes


@dataclass(frozen=True)
class SafetyEvaluation:
    """Resultado de avaliação do `ISafetyPlane` (`(bool allowed, bytes32 reasonCode)`)."""

    allowed: bool
    reason_code: bytes
    reason_name: str | None = None
    error_code: str | None = None
    error_detail: str | None = None

    def __post_init__(self) -> None:
        if self.reason_name is None and len(self.reason_code) == 32:
            object.__setattr__(self, "reason_name", decode_reason_code(self.reason_code))

    def __iter__(self) -> Iterator[bool | bytes]:
        yield self.allowed
        yield self.reason_code


@dataclass(frozen=True)
class SeamS6Evaluation:
    """Resultado de avaliação do `ISeamS6` (`(bool allowed, bytes32 reasonCode, bytes32 constitutionalRoot, bytes32 quorumDigest)`)."""

    allowed: bool
    reason_code: bytes
    constitutional_root: bytes = b"\x00" * 32
    quorum_digest: bytes = b"\x00" * 32
    reason_name: str | None = None
    error_code: str | None = None
    error_detail: str | None = None

    def __post_init__(self) -> None:
        if self.reason_name is None and len(self.reason_code) == 32:
            object.__setattr__(self, "reason_name", decode_reason_code(self.reason_code))

    @property
    def verdict(self) -> SeamS6Verdict:
        if self.allowed:
            return SeamS6Verdict.ALLOW
        if self.reason_code == ReasonCodes.WARDEN_HOLD:
            return SeamS6Verdict.HOLD
        return SeamS6Verdict.REJECT

    @property
    def is_allowed(self) -> bool:
        return self.allowed

    @property
    def is_hold(self) -> bool:
        return not self.allowed and self.reason_code == ReasonCodes.WARDEN_HOLD


@dataclass(frozen=True)
class OperationalEnvelope:
    """Envelope operacional imutável (`ISeamS7OperationalEnvelope.OperationalEnvelope`)."""

    model_id: bytes
    chain_id: int
    max_latency_ms: int
    hardware_profile_hash: bytes

    def __post_init__(self) -> None:
        if len(self.model_id) != 32:
            raise ValueError(f"model_id deve ter 32 bytes (recebido {len(self.model_id)})")
        if self.chain_id <= 0:
            raise ValueError(f"chain_id deve ser positivo (recebido {self.chain_id})")
        if self.max_latency_ms <= 0:
            raise ValueError(f"max_latency_ms deve ser positivo (recebido {self.max_latency_ms})")
        if len(self.hardware_profile_hash) != 32:
            raise ValueError(
                "hardware_profile_hash deve ter 32 bytes "
                f"(recebido {len(self.hardware_profile_hash)})"
            )

    def as_contract_tuple(self) -> tuple[bytes, int, int, bytes]:
        """Serializa o envelope no formato de tupla ABI do contrato `SeamS7AuthorityVerifier`."""
        return (
            self.model_id,
            self.chain_id,
            self.max_latency_ms,
            self.hardware_profile_hash,
        )


@dataclass(frozen=True)
class OperationalContext:
    """Contexto operacional observado (`ISeamS7OperationalEnvelope.OperationalContext`)."""

    model_id: bytes
    chain_id: int
    observed_latency_ms: int
    hardware_profile_hash: bytes

    def __post_init__(self) -> None:
        if len(self.model_id) != 32:
            raise ValueError(f"model_id deve ter 32 bytes (recebido {len(self.model_id)})")
        if self.chain_id < 0:
            raise ValueError(f"chain_id não pode ser negativo (recebido {self.chain_id})")
        if self.observed_latency_ms < 0:
            raise ValueError(
                f"observed_latency_ms não pode ser negativo (recebido {self.observed_latency_ms})"
            )
        if len(self.hardware_profile_hash) != 32:
            raise ValueError(
                "hardware_profile_hash deve ter 32 bytes "
                f"(recebido {len(self.hardware_profile_hash)})"
            )

    def as_contract_tuple(self) -> tuple[bytes, int, int, bytes]:
        """Serializa o contexto observado no formato de tupla ABI do `SeamS7AuthorityVerifier`."""
        return (
            self.model_id,
            self.chain_id,
            self.observed_latency_ms,
            self.hardware_profile_hash,
        )


@dataclass(frozen=True)
class SeamS7EnvelopeVerification:
    """Resultado de verificação/enforcement do Seam S7 com `OperationalEnvelope`."""

    approved: bool
    verdict: EnvelopeVerdict
    reason_code: bytes
    seam_digest: bytes = b"\x00" * 32
    reason_name: str | None = None
    error_code: str | None = None
    error_detail: str | None = None

    def __post_init__(self) -> None:
        if self.reason_name is None and len(self.reason_code) == 32:
            object.__setattr__(self, "reason_name", decode_reason_code(self.reason_code))

    @property
    def is_approved(self) -> bool:
        return self.approved and self.verdict == EnvelopeVerdict.APPROVED

    @property
    def is_hold(self) -> bool:
        return not self.approved and self.verdict == EnvelopeVerdict.HOLD

    @property
    def is_revoked(self) -> bool:
        return not self.approved and self.verdict == EnvelopeVerdict.REVOKE


@dataclass(frozen=True)
class SeamS7Verification:
    """Resultado de verificação do `ISeamS7` (`(bool approved, bytes32 reasonCode, bytes32 seamDigest)`)."""

    approved: bool
    reason_code: bytes
    seam_digest: bytes = b"\x00" * 32
    reason_name: str | None = None
    error_code: str | None = None
    error_detail: str | None = None

    def __post_init__(self) -> None:
        if self.reason_name is None and len(self.reason_code) == 32:
            object.__setattr__(self, "reason_name", decode_reason_code(self.reason_code))

    @property
    def is_approved(self) -> bool:
        return self.approved

    @property
    def is_revoked(self) -> bool:
        return not self.approved and self.reason_code == ReasonCodes.REJECTED_SEAM_S7_REVOKED


@dataclass(frozen=True)
class SignedActionRequest:
    """Requisição S1 assinada com ECDSA `low-s` e `v ∈ {27, 28}`."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1
    policy_epoch: int = 0


@dataclass(frozen=True)
class SignedSkillActionRequest:
    """Requisição Stage 3 vinculada a `(skillId, skillHash)` para `executeAction` (10 campos)."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    skill_id: bytes
    skill_hash: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1


@dataclass(frozen=True)
class SignedTypedActionRequest:
    """Requisição tipada Stage 3 para `ActionGate.executeTypedAction` (11 campos)."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    action_type: ActionType
    dapp_name: str
    skill_hash: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1


@dataclass(frozen=True)
class SignedActionRequestV2:
    """Requisição S1 versionada (`ActionGate.ActionRequestV2`) assinada com ECDSA `low-s`."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1
    capability_flags: int = 0
    skill_id: bytes = b"\x00" * 32
    skill_hash: bytes = b"\x00" * 32
    action_type: ActionType = ActionType.CHAT
    dapp_name: str = ""
    proof_scheme_id: bytes = b"\x00" * 32
    workload_id: bytes = b"\x00" * 32
    proof_envelope: bytes = b""
    proof_public_inputs: tuple[bytes, ...] = ()
    tee_attestation: bytes = b""
    dual_factor: tuple[
        tuple[int, int],
        tuple[tuple[int, int], tuple[int, int]],
        tuple[int, int],
        tuple[int, int],
        bytes,
        bytes,
    ] = ((0, 0), ((0, 0), (0, 0)), (0, 0), (0, 0), b"\x00" * 32, b"")
    action_scope: bytes = b"\x00" * 32
    plan_id: bytes = b"\x00" * 32
    step_index: int = 0
    parent_receipt_hash: bytes = b"\x00" * 32
    policy_epoch: int = 0
    prereg_manifest_digest: bytes = b"\x00" * 32

    def as_contract_tuple(self) -> tuple[object, ...]:
        return (
            self.proposal_hash,
            self.model_id,
            self.nonce,
            self.prompt,
            self.signature,
            self.pubkey,
            self.signature_scheme,
            self.capability_flags,
            self.skill_id,
            self.skill_hash,
            int(self.action_type),
            self.dapp_name,
            self.proof_scheme_id,
            self.workload_id,
            self.proof_envelope,
            list(self.proof_public_inputs),
            self.tee_attestation,
            self.dual_factor,
            self.action_scope,
            self.plan_id,
            self.step_index,
            self.parent_receipt_hash,
            self.policy_epoch,
            self.prereg_manifest_digest,
        )


@dataclass(frozen=True)
class GateExecutionResult:
    """Resultado espelho de `ActionGate.GateResult`."""

    approved: bool
    reason_code: bytes
    receipt_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    reply: bytes


@dataclass(frozen=True)
class TypedGateExecutionResult:
    """Resultado espelho de `ActionGate.TypedGateResult`."""

    approved: bool
    reason_code: bytes
    receipt_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    reply: bytes
    skill_hash: bytes


@dataclass(frozen=True)
class SignedSafetyVetoRecord:
    """Espelho de `ISafetyPlane.SignedSafetyVeto`."""

    active: bool
    veto_hash: bytes
    guardian: str
    reason_code: bytes
    signature_scheme: bytes
    signature: bytes
    recorded_at: int


@dataclass(frozen=True)
class EnvelopeRecoveryProof:
    """Prova assinada de recuperação do envelope operacional (`IGuardianHierarchy.EnvelopeRecoveryProof`)."""

    envelope_digest: bytes
    recovery_evidence_digest: bytes
    measured_at: int
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1

    def __post_init__(self) -> None:
        if len(self.envelope_digest) != 32:
            raise ValueError(
                f"envelope_digest deve ter 32 bytes (recebido {len(self.envelope_digest)})"
            )
        if len(self.recovery_evidence_digest) != 32:
            raise ValueError(
                "recovery_evidence_digest deve ter 32 bytes "
                f"(recebido {len(self.recovery_evidence_digest)})"
            )
        if isinstance(self.measured_at, bool) or self.measured_at < 0 or self.measured_at >= 2**64:
            raise ValueError(f"measured_at deve ser uint64 válido (recebido {self.measured_at})")
        if len(self.signature_scheme) != 32:
            raise ValueError(
                f"signature_scheme deve ter 32 bytes (recebido {len(self.signature_scheme)})"
            )

    def as_contract_tuple(self) -> tuple[bytes, bytes, int, bytes, bytes, bytes]:
        """Serializa a prova no formato de tupla ABI do contrato `SafetyPlane`."""
        return (
            self.envelope_digest,
            self.recovery_evidence_digest,
            self.measured_at,
            self.signature,
            self.pubkey,
            self.signature_scheme,
        )


class SafetyPlaneProtocol(Protocol):
    """Contrato Python da interface canônica `ISafetyPlane` (Stage 3)."""

    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> SafetyEvaluation | tuple[bool, bytes]: ...

    def is_action_allowed(
        self,
        proposal_hash: bytes,
        model_id: bytes,
    ) -> tuple[bool, bytes]: ...

    def record_signed_safety_veto(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> bytes: ...

    def get_signed_safety_veto(self, proposal_hash: bytes) -> SignedSafetyVetoRecord: ...


class SafetyPlaneClient:
    """Adaptador `web3.py` para `SafetyPlane.sol` usando a ABI `agievm-abi-v1`."""

    def __init__(
        self,
        w3: Web3,
        address: str,
        *,
        chain_id: int | None = None,
        rpc_policy: RpcResiliencePolicy | None = None,
        _sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self._chain_id = chain_id
        self.rpc_policy: RpcResiliencePolicy = (
            rpc_policy if rpc_policy is not None else RpcResiliencePolicy()
        )
        self._rpc = _RpcExecutor(w3, self.rpc_policy, sleep_fn=_sleep_fn)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("SafetyPlane"),
        )

    def _contract_for(self, w3: Web3) -> Contract:
        return self._rpc.contract_for(
            w3,
            primary_contract=self.contract,
            address=self.address,
            abi_name="SafetyPlane",
        )

    @property
    def chain_id(self) -> int:
        if self._chain_id is not None:
            return self._chain_id
        return self._rpc.execute(lambda w3: int(w3.eth.chain_id))

    def compute_signed_veto_digest_local(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes = ReasonCodes.SAFETY_VETO,
    ) -> bytes:
        return compute_signed_veto_digest(
            chain_id=self.chain_id,
            safety_plane_address=self.address,
            proposal_hash=proposal_hash,
            reason_code=reason_code,
        )

    def is_action_allowed(
        self,
        proposal_hash: bytes,
        model_id: bytes,
    ) -> tuple[bool, bytes]:
        allowed, reason_code = self._rpc.execute(
            lambda w3: (
                self._contract_for(w3).functions.isActionAllowed(proposal_hash, model_id).call()
            )
        )
        return bool(allowed), bytes(reason_code)

    def encode_evaluate_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata S1 para `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "evaluateAction",
                args=[proposal_hash, model_id, signer_key],
            )
        )

    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
        *,
        raise_on_rpc_error: bool = False,
    ) -> SafetyEvaluation:
        """Executa `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` em modo fail-closed.

        Por padrão retorna `SafetyEvaluation(False, ReasonCodes.REJECTED_INDETERMINATE, ...)` com
        `error_code` e `error_detail` preenchidos quando ocorre falha RPC. Quando
        `raise_on_rpc_error=True`, levanta `AgievmRpcError` / `AgievmContractError`.
        """
        try:
            allowed, reason_code = self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.evaluateAction(
                        proposal_hash,
                        model_id,
                        signer_key,
                    )
                    .call()
                )
            )
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="SafetyPlane.evaluateAction")
            if raise_on_rpc_error:
                raise classified from exc
            return SafetyEvaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_INDETERMINATE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_INDETERMINATE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SafetyEvaluation(
            allowed=bool(allowed),
            reason_code=reason_bytes,
            reason_name=decode_reason_code(reason_bytes),
        )

    def record_signed_safety_veto(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> bytes:
        veto_hash = self._rpc.execute(
            lambda w3: (
                self._contract_for(w3)
                .functions.recordSignedSafetyVeto(
                    proposal_hash,
                    reason_code,
                    signature,
                    pubkey,
                    signature_scheme,
                )
                .call()
            )
        )
        return bytes(veto_hash)

    def get_signed_safety_veto(self, proposal_hash: bytes) -> SignedSafetyVetoRecord:
        active, veto_hash, guardian, reason_code, signature_scheme, signature, recorded_at = (
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3).functions.getSignedSafetyVeto(proposal_hash).call()
                )
            )
        )
        return SignedSafetyVetoRecord(
            active=bool(active),
            veto_hash=bytes(veto_hash),
            guardian=Web3.to_checksum_address(guardian),
            reason_code=bytes(reason_code),
            signature_scheme=bytes(signature_scheme),
            signature=bytes(signature),
            recorded_at=int(recorded_at),
        )

    def _send_write_tx(
        self,
        data: str,
        *,
        sender: str | None = None,
        tx_params: TxParams | None = None,
    ) -> bytes:
        tx: dict[str, Any] = dict(tx_params) if tx_params is not None else {}
        tx["to"] = self.address
        tx["data"] = data
        if sender is not None:
            tx["from"] = Web3.to_checksum_address(sender)
        tx_hash = self._rpc.execute(lambda w3: w3.eth.send_transaction(tx))  # type: ignore[arg-type]
        return bytes(tx_hash)

    def encode_place_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes = ReasonCodes.SAFETY_HOLD,
    ) -> str:
        """Codifica calldata ABI para `SafetyPlane.placeProposalHold(bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "placeProposalHold",
                args=[proposal_hash, reason_code],
            )
        )

    def place_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes = ReasonCodes.SAFETY_HOLD,
        sender: str | None = None,
        tx_params: TxParams | None = None,
    ) -> bytes:
        """Envia transação L7 `SafetyPlane.placeProposalHold(bytes32,bytes32)`."""
        data = self.encode_place_proposal_hold(
            proposal_hash=proposal_hash,
            reason_code=reason_code,
        )
        return self._send_write_tx(data, sender=sender, tx_params=tx_params)

    def encode_approve_recovery_action(self, *, action_hash: bytes) -> str:
        """Codifica calldata ABI para `SafetyPlane.approveRecoveryAction(bytes32)`."""
        return str(
            self.contract.encode_abi(
                "approveRecoveryAction",
                args=[action_hash],
            )
        )

    def approve_recovery_action(
        self,
        *,
        action_hash: bytes,
        sender: str | None = None,
        tx_params: TxParams | None = None,
    ) -> bytes:
        """Envia transação L7 `SafetyPlane.approveRecoveryAction(bytes32)`."""
        data = self.encode_approve_recovery_action(action_hash=action_hash)
        return self._send_write_tx(data, sender=sender, tx_params=tx_params)

    def encode_release_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        proof: EnvelopeRecoveryProof,
    ) -> str:
        """Codifica calldata ABI para `SafetyPlane.releaseProposalHold(bytes32,EnvelopeRecoveryProof)`."""
        return str(
            self.contract.encode_abi(
                "releaseProposalHold",
                args=[proposal_hash, proof.as_contract_tuple()],
            )
        )

    def release_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        proof: EnvelopeRecoveryProof,
        sender: str | None = None,
        tx_params: TxParams | None = None,
    ) -> bytes:
        """Envia transação L7 `SafetyPlane.releaseProposalHold(bytes32,EnvelopeRecoveryProof)`."""
        data = self.encode_release_proposal_hold(proposal_hash=proposal_hash, proof=proof)
        return self._send_write_tx(data, sender=sender, tx_params=tx_params)

    def encode_disarm_circuit_breaker(self, *, proof: EnvelopeRecoveryProof) -> str:
        """Codifica calldata ABI para `SafetyPlane.disarmCircuitBreaker(EnvelopeRecoveryProof)`."""
        return str(
            self.contract.encode_abi(
                "disarmCircuitBreaker",
                args=[proof.as_contract_tuple()],
            )
        )

    def disarm_circuit_breaker(
        self,
        *,
        proof: EnvelopeRecoveryProof,
        sender: str | None = None,
        tx_params: TxParams | None = None,
    ) -> bytes:
        """Envia transação L7 `SafetyPlane.disarmCircuitBreaker(EnvelopeRecoveryProof)`."""
        data = self.encode_disarm_circuit_breaker(proof=proof)
        return self._send_write_tx(data, sender=sender, tx_params=tx_params)

    def verify_ep_quorum(
        self,
        proposal_hash: bytes,
        *,
        min_risk_tier: EpQuorumRiskTier = EpQuorumRiskTier.NONE,
        raise_on_rpc_error: bool = False,
    ) -> SafetyEvaluation:
        """Consulta `SafetyPlane.verifyEpQuorumForTier` via RPC em modo fail-closed.

        Retorna `SafetyEvaluation(False, ReasonCodes.REJECTED_INDETERMINATE, ...)` quando
        ocorre erro de transporte/RPC (salvo `raise_on_rpc_error=True`).
        """
        try:
            if min_risk_tier == EpQuorumRiskTier.NONE:
                satisfied, reason_code = self._rpc.execute(
                    lambda w3: self._contract_for(w3).functions.verifyEpQuorum(proposal_hash).call()
                )
            else:
                satisfied, reason_code = self._rpc.execute(
                    lambda w3: (
                        self._contract_for(w3)
                        .functions.verifyEpQuorumForTier(proposal_hash, int(min_risk_tier))
                        .call()
                    )
                )
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="SafetyPlane.verifyEpQuorumForTier")
            if raise_on_rpc_error:
                raise classified from exc
            return SafetyEvaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_INDETERMINATE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_INDETERMINATE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SafetyEvaluation(
            allowed=bool(satisfied),
            reason_code=reason_bytes,
            reason_name=decode_reason_code(reason_bytes),
        )

    def get_ep_quorum_state(self, proposal_hash: bytes) -> EpQuorumStateRecord:
        """Consulta `SafetyPlane.getEpQuorumState(bytes32)` via RPC."""
        (
            exists,
            revoked,
            risk_tier,
            required_approvals,
            approval_count,
            approval_window,
            opened_at,
            expires_at,
            requires_order,
            policy_epoch_id,
        ) = self._rpc.execute(
            lambda w3: self._contract_for(w3).functions.getEpQuorumState(proposal_hash).call()
        )
        return EpQuorumStateRecord(
            exists=bool(exists),
            revoked=bool(revoked),
            risk_tier=EpQuorumRiskTier(int(risk_tier)),
            required_approvals=int(required_approvals),
            approval_count=int(approval_count),
            approval_window=int(approval_window),
            opened_at=int(opened_at),
            expires_at=int(expires_at),
            requires_order=bool(requires_order),
            policy_epoch_id=int(policy_epoch_id),
        )


@dataclass(frozen=True)
class EpQuorumStateRecord:
    """Espelho imutável de `ISafetyPlaneV4.EpQuorumState` retornado via RPC."""

    exists: bool
    revoked: bool
    risk_tier: EpQuorumRiskTier
    required_approvals: int
    approval_count: int
    approval_window: int
    opened_at: int
    expires_at: int
    requires_order: bool
    policy_epoch_id: int


@dataclass(frozen=True)
class Stage0Receipt:
    """Recibo S3 serializável em JSON para auditoria externa via `verify_receipt.py`."""

    chain_id: int
    gate_address: str
    model_address: str
    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    reply: bytes
    chat_seed: bytes
    reply_hash: bytes
    receipt_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    model_name: str | None = None
    seed_salt: bytes | None = None
    model_registry_address: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chain_id": self.chain_id,
            "gate_address": Web3.to_checksum_address(self.gate_address),
            "model_address": Web3.to_checksum_address(self.model_address),
            "proposal_hash": _to_hex(self.proposal_hash),
            "model_id": _to_hex(self.model_id),
            "nonce": self.nonce,
            "prompt": _to_hex(self.prompt),
            "reply": _to_hex(self.reply),
            "chat_seed": _to_hex(self.chat_seed),
            "reply_hash": _to_hex(self.reply_hash),
            "receipt_hash": _to_hex(self.receipt_hash),
            "gate_version": _to_hex(self.gate_version),
            "policy_id": _to_hex(self.policy_id),
            "signature_scheme": _to_hex(self.signature_scheme),
        }
        if self.model_name is not None:
            payload["model_name"] = self.model_name
        if self.seed_salt is not None:
            payload["seed_salt"] = _to_hex(self.seed_salt)
        if self.model_registry_address is not None:
            payload["model_registry_address"] = Web3.to_checksum_address(
                self.model_registry_address
            )
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Stage0Receipt:
        return cls(
            chain_id=int(data["chain_id"]),
            gate_address=Web3.to_checksum_address(data["gate_address"]),
            model_address=Web3.to_checksum_address(data["model_address"]),
            proposal_hash=_from_hex(data["proposal_hash"]),
            model_id=_from_hex(data["model_id"]),
            nonce=int(data["nonce"]),
            prompt=_from_hex(data["prompt"]),
            reply=_from_hex(data["reply"]),
            chat_seed=_from_hex(data["chat_seed"]),
            reply_hash=_from_hex(data["reply_hash"]),
            receipt_hash=_from_hex(data["receipt_hash"]),
            gate_version=_from_hex(data["gate_version"]),
            policy_id=_from_hex(data["policy_id"]),
            signature_scheme=_from_hex(data["signature_scheme"]),
            model_name=data.get("model_name"),
            seed_salt=_from_hex(data["seed_salt"]) if data.get("seed_salt") else None,
            model_registry_address=(
                Web3.to_checksum_address(data["model_registry_address"])
                if data.get("model_registry_address")
                else None
            ),
        )


class ChatModelClient:
    """Adaptador `web3.py` para a interface canônica `IChatModel` do whitepaper ChatEVM."""

    def __init__(
        self,
        w3: Web3,
        address: str,
        *,
        rpc_policy: RpcResiliencePolicy | None = None,
        _sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.rpc_policy: RpcResiliencePolicy = (
            rpc_policy if rpc_policy is not None else RpcResiliencePolicy()
        )
        self._rpc = _RpcExecutor(w3, self.rpc_policy, sleep_fn=_sleep_fn)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("IChatModel"),
        )

    def _contract_for(self, w3: Web3) -> Contract:
        return self._rpc.contract_for(
            w3,
            primary_contract=self.contract,
            address=self.address,
            abi_name="IChatModel",
        )

    def chat(self, prompt: bytes) -> ChatAnswer:
        read, reply, seed = self._rpc.execute(
            lambda w3: self._contract_for(w3).functions.chat(prompt).call()
        )
        return ChatAnswer(read=bytes(read), reply=bytes(reply), seed=bytes(seed))

    def replay(self, prompt: bytes, seed: bytes) -> ChatAnswer:
        read, reply, returned_seed = self._rpc.execute(
            lambda w3: self._contract_for(w3).functions.replay(prompt, seed).call()
        )
        return ChatAnswer(
            read=bytes(read),
            reply=bytes(reply),
            seed=bytes(returned_seed),
        )

    def card(self) -> str:
        return str(self._rpc.execute(lambda w3: self._contract_for(w3).functions.card().call()))


class SeamS6Client:
    """Adaptador `web3.py` S1 para `ISeamS6` (Camada L7 constitucional e estado `HOLD`)."""

    def __init__(
        self,
        w3: Web3,
        address: str,
        *,
        rpc_policy: RpcResiliencePolicy | None = None,
        _sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.rpc_policy: RpcResiliencePolicy = (
            rpc_policy if rpc_policy is not None else RpcResiliencePolicy()
        )
        self._rpc = _RpcExecutor(w3, self.rpc_policy, sleep_fn=_sleep_fn)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("ISeamS6"),
        )

    def _contract_for(self, w3: Web3) -> Contract:
        return self._rpc.contract_for(
            w3,
            primary_contract=self.contract,
            address=self.address,
            abi_name="ISeamS6",
        )

    def encode_evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata para `ISeamS6.evaluateSeamS6(bytes32,bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "evaluateSeamS6",
                args=[proposal_hash, model_id, signer_key],
            )
        )

    @staticmethod
    def decode_seam_s6_evaluation(raw: bytes | str) -> SeamS6Evaluation:
        """Decodifica retorno ABI `SeamS6Evaluation(bool allowed, bytes32 reasonCode, bytes32 constitutionalRoot, bytes32 quorumDigest)`."""
        data = _from_hex(raw)
        allowed, reason_code, constitutional_root, quorum_digest = abi_decode(
            ["bool", "bytes32", "bytes32", "bytes32"],
            data,
        )
        return SeamS6Evaluation(
            allowed=bool(allowed),
            reason_code=bytes(reason_code),
            constitutional_root=bytes(constitutional_root),
            quorum_digest=bytes(quorum_digest),
        )

    def evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
        raise_on_rpc_error: bool = False,
    ) -> SeamS6Evaluation:
        """Invoca `ISeamS6.evaluateSeamS6` em modo fail-closed (`REJECTED_SEAM_S6_UNAVAILABLE` em falha RPC)."""
        try:
            allowed, reason_code, constitutional_root, quorum_digest = self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.evaluateSeamS6(
                        proposal_hash,
                        model_id,
                        signer_key,
                    )
                    .call()
                )
            )
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="ISeamS6.evaluateSeamS6")
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS6Evaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SeamS6Evaluation(
            allowed=bool(allowed),
            reason_code=reason_bytes,
            constitutional_root=bytes(constitutional_root),
            quorum_digest=bytes(quorum_digest),
            reason_name=decode_reason_code(reason_bytes),
        )

    def constitutional_root(self) -> bytes:
        """Retorna a raiz constitucional imutável ancorada em `ISeamS6.constitutionalRoot()`."""
        return bytes(
            self._rpc.execute(
                lambda w3: self._contract_for(w3).functions.constitutionalRoot().call()
            )
        )


class SeamS7Client:
    """Adaptador `web3.py` S1 para `ISeamS7` / `SeamS7AuthorityVerifier` (AuthorityToken L9)."""

    def __init__(
        self,
        w3: Web3,
        address: str,
        *,
        rpc_policy: RpcResiliencePolicy | None = None,
        _sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.rpc_policy: RpcResiliencePolicy = (
            rpc_policy if rpc_policy is not None else RpcResiliencePolicy()
        )
        self._rpc = _RpcExecutor(w3, self.rpc_policy, sleep_fn=_sleep_fn)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("SeamS7AuthorityVerifier"),
        )

    def _contract_for(self, w3: Web3) -> Contract:
        return self._rpc.contract_for(
            w3,
            primary_contract=self.contract,
            address=self.address,
            abi_name="SeamS7AuthorityVerifier",
        )

    def encode_verify_seam_s7(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata para `ISeamS7.verifySeamS7(bytes32,bytes32,bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "verifySeamS7",
                args=[proposal_hash, model_id, message_hash, signer_key],
            )
        )

    def encode_register_authority_token_with_envelope(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        commit_certificate_digest: bytes,
        expires_at: int,
        prereg_refutation_hash: bytes,
        envelope: OperationalEnvelope,
    ) -> str:
        """Codifica calldata para `SeamS7AuthorityVerifier.registerAuthorityTokenWithEnvelope(AuthorityGrant, OperationalEnvelope)`."""
        return str(
            self.contract.encode_abi(
                "registerAuthorityTokenWithEnvelope",
                args=[
                    (
                        proposal_hash,
                        model_id,
                        message_hash,
                        signer_key,
                        commit_certificate_digest,
                        expires_at,
                        prereg_refutation_hash,
                    ),
                    envelope.as_contract_tuple(),
                ],
            )
        )

    def encode_verify_seam_s7_with_envelope(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        context: OperationalContext,
    ) -> str:
        """Codifica calldata para `SeamS7AuthorityVerifier.verifySeamS7WithEnvelope(...)`."""
        return str(
            self.contract.encode_abi(
                "verifySeamS7WithEnvelope",
                args=[
                    proposal_hash,
                    model_id,
                    message_hash,
                    signer_key,
                    context.as_contract_tuple(),
                ],
            )
        )

    def encode_enforce_seam_s7_with_envelope(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        context: OperationalContext,
    ) -> str:
        """Codifica calldata para `SeamS7AuthorityVerifier.enforceSeamS7WithEnvelope(...)`."""
        return str(
            self.contract.encode_abi(
                "enforceSeamS7WithEnvelope",
                args=[
                    proposal_hash,
                    model_id,
                    message_hash,
                    signer_key,
                    context.as_contract_tuple(),
                ],
            )
        )

    def encode_revoke_authority_token(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata para `SeamS7AuthorityVerifier.revokeAuthorityToken(...)`."""
        return str(
            self.contract.encode_abi(
                "revokeAuthorityToken",
                args=[proposal_hash, model_id, message_hash, signer_key],
            )
        )

    @staticmethod
    def decode_seam_s7_verification(raw: bytes | str) -> SeamS7Verification:
        """Decodifica retorno ABI `(bool approved, bytes32 reasonCode, bytes32 seamDigest)`."""
        data = _from_hex(raw)
        approved, reason_code, seam_digest = abi_decode(
            ["bool", "bytes32", "bytes32"],
            data,
        )
        return SeamS7Verification(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            seam_digest=bytes(seam_digest),
        )

    def verify_seam_s7(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        raise_on_rpc_error: bool = False,
    ) -> SeamS7Verification:
        """Invoca `ISeamS7.verifySeamS7` em modo fail-closed (`REJECTED_SEAM_S7_FAILED` em falha RPC)."""
        try:
            approved, reason_code, seam_digest = self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.verifySeamS7(
                        proposal_hash,
                        model_id,
                        message_hash,
                        signer_key,
                    )
                    .call()
                )
            )
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="ISeamS7.verifySeamS7")
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS7Verification(
                approved=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S7_FAILED,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S7_FAILED),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SeamS7Verification(
            approved=bool(approved),
            reason_code=reason_bytes,
            seam_digest=bytes(seam_digest),
            reason_name=decode_reason_code(reason_bytes),
        )

    @staticmethod
    def decode_seam_s7_envelope_verification(raw: bytes | str) -> SeamS7EnvelopeVerification:
        """Decodifica retorno ABI `(bool approved, uint8 verdict, bytes32 reasonCode, bytes32 seamDigest)`."""
        data = _from_hex(raw)
        approved, verdict_raw, reason_code, seam_digest = abi_decode(
            ["bool", "uint8", "bytes32", "bytes32"],
            data,
        )
        return SeamS7EnvelopeVerification(
            approved=bool(approved),
            verdict=EnvelopeVerdict(int(verdict_raw)),
            reason_code=bytes(reason_code),
            seam_digest=bytes(seam_digest),
        )

    def verify_seam_s7_with_envelope(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        context: OperationalContext,
        raise_on_rpc_error: bool = False,
    ) -> SeamS7EnvelopeVerification:
        """Invoca `SeamS7AuthorityVerifier.verifySeamS7WithEnvelope` em modo fail-closed."""
        try:
            approved, verdict_raw, reason_code, seam_digest = self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.verifySeamS7WithEnvelope(
                        proposal_hash,
                        model_id,
                        message_hash,
                        signer_key,
                        context.as_contract_tuple(),
                    )
                    .call()
                )
            )
        except Exception as exc:
            classified = classify_rpc_exception(
                exc,
                method="SeamS7AuthorityVerifier.verifySeamS7WithEnvelope",
            )
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS7EnvelopeVerification(
                approved=False,
                verdict=EnvelopeVerdict.REVOKE,
                reason_code=ReasonCodes.REJECTED_SEAM_S7_FAILED,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S7_FAILED),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SeamS7EnvelopeVerification(
            approved=bool(approved),
            verdict=EnvelopeVerdict(int(verdict_raw)),
            reason_code=reason_bytes,
            seam_digest=bytes(seam_digest),
            reason_name=decode_reason_code(reason_bytes),
        )

    def enforce_seam_s7_with_envelope(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        context: OperationalContext,
        sender: str | None = None,
        raise_on_rpc_error: bool = False,
    ) -> SeamS7EnvelopeVerification:
        """Invoca `SeamS7AuthorityVerifier.enforceSeamS7WithEnvelope` em modo fail-closed."""
        tx_params: TxParams = {}
        if sender is not None:
            tx_params["from"] = Web3.to_checksum_address(sender)
        try:
            approved, verdict_raw, reason_code, seam_digest = self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.enforceSeamS7WithEnvelope(
                        proposal_hash,
                        model_id,
                        message_hash,
                        signer_key,
                        context.as_contract_tuple(),
                    )
                    .call(tx_params)
                )
            )
        except Exception as exc:
            classified = classify_rpc_exception(
                exc,
                method="SeamS7AuthorityVerifier.enforceSeamS7WithEnvelope",
            )
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS7EnvelopeVerification(
                approved=False,
                verdict=EnvelopeVerdict.REVOKE,
                reason_code=ReasonCodes.REJECTED_SEAM_S7_FAILED,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S7_FAILED),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        reason_bytes = bytes(reason_code)
        return SeamS7EnvelopeVerification(
            approved=bool(approved),
            verdict=EnvelopeVerdict(int(verdict_raw)),
            reason_code=reason_bytes,
            seam_digest=bytes(seam_digest),
            reason_name=decode_reason_code(reason_bytes),
        )

    def compute_authority_digest(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        commit_certificate_digest: bytes,
        expires_at: int,
        prereg_refutation_hash: bytes,
    ) -> bytes:
        """Invoca `SeamS7AuthorityVerifier.computeAuthorityDigest(...)` on-chain."""
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.computeAuthorityDigest(
                        proposal_hash,
                        model_id,
                        message_hash,
                        signer_key,
                        commit_certificate_digest,
                        expires_at,
                        prereg_refutation_hash,
                    )
                    .call()
                )
            )
        )


class ActionGateClient:
    """Cliente S1/S3 para `ActionGate.sol` usando ABIs fixadas de `arkhe-chain`."""

    def __init__(
        self,
        w3: Web3,
        gate_address: str,
        *,
        chain_id: int | None = None,
        gate_version: bytes = DEFAULT_GATE_VERSION,
        policy_id: bytes = DEFAULT_POLICY_ID,
        safety_plane: SafetyPlaneProtocol | None = None,
        safety_plane_address: str | None = None,
        seam_s6_address: str | None = None,
        seam_s7_address: str | None = None,
        rpc_policy: RpcResiliencePolicy | None = None,
        _sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.w3 = w3
        self.gate_address = Web3.to_checksum_address(gate_address)
        self._chain_id = chain_id
        self.gate_version = gate_version
        self.policy_id = policy_id
        self.rpc_policy: RpcResiliencePolicy = (
            rpc_policy if rpc_policy is not None else RpcResiliencePolicy()
        )
        self._rpc = _RpcExecutor(w3, self.rpc_policy, sleep_fn=_sleep_fn)
        self.contract: Contract = w3.eth.contract(
            address=self.gate_address,
            abi=load_abi("ActionGate"),
        )
        if safety_plane is not None:
            self.safety_plane: SafetyPlaneProtocol | None = safety_plane
        elif safety_plane_address is not None:
            self.safety_plane = SafetyPlaneClient(
                w3,
                safety_plane_address,
                chain_id=chain_id,
                rpc_policy=self.rpc_policy,
                _sleep_fn=_sleep_fn,
            )
        else:
            self.safety_plane = None
        self.seam_s6: SeamS6Client | None = (
            SeamS6Client(
                w3,
                seam_s6_address,
                rpc_policy=self.rpc_policy,
                _sleep_fn=_sleep_fn,
            )
            if seam_s6_address is not None
            else None
        )
        self.seam_s7: SeamS7Client | None = (
            SeamS7Client(
                w3,
                seam_s7_address,
                rpc_policy=self.rpc_policy,
                _sleep_fn=_sleep_fn,
            )
            if seam_s7_address is not None
            else None
        )

    def _contract_for(self, w3: Web3) -> Contract:
        return self._rpc.contract_for(
            w3,
            primary_contract=self.contract,
            address=self.gate_address,
            abi_name="ActionGate",
        )

    @property
    def chain_id(self) -> int:
        if self._chain_id is not None:
            return self._chain_id
        return self._rpc.execute(lambda w3: int(w3.eth.chain_id))

    def resolve_safety_plane(self) -> SafetyPlaneProtocol:
        """Retorna o `SafetyPlane` configurado ou resolve `ActionGate.safetyPlane()`."""
        if self.safety_plane is None:
            addr = str(
                self._rpc.execute(lambda w3: self._contract_for(w3).functions.safetyPlane().call())
            )
            self.safety_plane = SafetyPlaneClient(
                self.w3,
                addr,
                chain_id=self._chain_id,
                rpc_policy=self.rpc_policy,
                _sleep_fn=self._rpc.sleep_fn,
            )
        return self.safety_plane

    def evaluate_safety_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
        raise_on_rpc_error: bool = False,
    ) -> SafetyEvaluation:
        """Invoca `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` com fail-closed."""
        try:
            plane = self.resolve_safety_plane()
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="ActionGate.safetyPlane")
            if raise_on_rpc_error:
                raise classified from exc
            return SafetyEvaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_INDETERMINATE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_INDETERMINATE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        if isinstance(plane, SafetyPlaneClient):
            return plane.evaluate_action(
                proposal_hash=proposal_hash,
                model_id=model_id,
                signer_key=signer_key,
                raise_on_rpc_error=raise_on_rpc_error,
            )
        try:
            result = plane.evaluate_action(proposal_hash, model_id, signer_key)
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="SafetyPlane.evaluateAction")
            if raise_on_rpc_error:
                raise classified from exc
            return SafetyEvaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_INDETERMINATE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_INDETERMINATE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        if isinstance(result, SafetyEvaluation):
            return result
        allowed, reason_code = result
        reason_bytes = bytes(reason_code)
        return SafetyEvaluation(
            allowed=bool(allowed),
            reason_code=reason_bytes,
            reason_name=decode_reason_code(reason_bytes),
        )

    def resolve_seam_s6(self) -> SeamS6Client:
        """Retorna o `SeamS6Client` configurado ou resolve `ActionGate.seamS6()`."""
        if self.seam_s6 is None:
            addr = str(
                self._rpc.execute(lambda w3: self._contract_for(w3).functions.seamS6().call())
            )
            self.seam_s6 = SeamS6Client(
                self.w3,
                addr,
                rpc_policy=self.rpc_policy,
                _sleep_fn=self._rpc.sleep_fn,
            )
        return self.seam_s6

    def evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
        raise_on_rpc_error: bool = False,
    ) -> SeamS6Evaluation:
        """Invoca `ISeamS6.evaluateSeamS6` com fail-closed (`REJECTED_SEAM_S6_UNAVAILABLE`)."""
        try:
            s6 = self.resolve_seam_s6()
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="ActionGate.seamS6")
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS6Evaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        return s6.evaluate_seam_s6(
            proposal_hash=proposal_hash,
            model_id=model_id,
            signer_key=signer_key,
            raise_on_rpc_error=raise_on_rpc_error,
        )

    def resolve_seam_s7(self) -> SeamS7Client:
        """Retorna o `SeamS7Client` configurado ou resolve `ActionGate.seamS7()`."""
        if self.seam_s7 is None:
            addr = str(
                self._rpc.execute(lambda w3: self._contract_for(w3).functions.seamS7().call())
            )
            self.seam_s7 = SeamS7Client(
                self.w3,
                addr,
                rpc_policy=self.rpc_policy,
                _sleep_fn=self._rpc.sleep_fn,
            )
        return self.seam_s7

    def verify_seam_s7(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        message_hash: bytes,
        signer_key: bytes,
        raise_on_rpc_error: bool = False,
    ) -> SeamS7Verification:
        """Invoca `ISeamS7.verifySeamS7` em modo fail-closed (`REJECTED_SEAM_S7_MISSING`/`FAILED`)."""
        try:
            s7 = self.resolve_seam_s7()
        except Exception as exc:
            classified = classify_rpc_exception(exc, method="ActionGate.seamS7")
            if raise_on_rpc_error:
                raise classified from exc
            return SeamS7Verification(
                approved=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S7_FAILED,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S7_FAILED),
                error_code=classified.error_code,
                error_detail=classified.detail,
            )
        if s7.address == "0x0000000000000000000000000000000000000000":
            return SeamS7Verification(
                approved=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S7_MISSING,
                reason_name=decode_reason_code(ReasonCodes.REJECTED_SEAM_S7_MISSING),
            )
        return s7.verify_seam_s7(
            proposal_hash=proposal_hash,
            model_id=model_id,
            message_hash=message_hash,
            signer_key=signer_key,
            raise_on_rpc_error=raise_on_rpc_error,
        )

    def receipt_seam_s7_digest(self, receipt_hash: bytes) -> bytes:
        """Lê `ActionGate.receiptSeamS7Digest(bytes32)` para o recibo ancorado."""
        return bytes(
            self._rpc.execute(
                lambda w3: self._contract_for(w3).functions.receiptSeamS7Digest(receipt_hash).call()
            )
        )

    def last_terminal_state(self) -> bytes:
        """Lê `ActionGate.lastTerminalState()` (`APPROVED` ou `G_FAIL`)."""
        return bytes(
            self._rpc.execute(
                lambda w3: self._contract_for(w3).functions.lastTerminalState().call()
            )
        )

    def last_failure_cause(self) -> bytes:
        """Lê `ActionGate.lastFailureCause()` para a última falha em curto-circuito `G_FAIL`."""
        return bytes(
            self._rpc.execute(lambda w3: self._contract_for(w3).functions.lastFailureCause().call())
        )

    def proposal_terminal_state(self, proposal_hash: bytes) -> bytes:
        """Lê `ActionGate.proposalTerminalState(bytes32)` para uma proposta específica."""
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3).functions.proposalTerminalState(proposal_hash).call()
                )
            )
        )

    def proposal_failure_cause(self, proposal_hash: bytes) -> bytes:
        """Lê `ActionGate.proposalFailureCause(bytes32)` para uma proposta específica."""
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3).functions.proposalFailureCause(proposal_hash).call()
                )
            )
        )

    def is_g_fail(self, proposal_hash: bytes | None = None) -> bool:
        """Retorna `True` quando o estado terminal (`lastTerminalState` ou da proposta) é `G_FAIL`."""
        state = (
            self.proposal_terminal_state(proposal_hash)
            if proposal_hash is not None
            else self.last_terminal_state()
        )
        return state == ReasonCodes.G_FAIL

    def compute_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        policy_epoch: int = 0,
    ) -> bytes:
        return compute_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            policy_epoch=policy_epoch,
        )

    def compute_skill_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
    ) -> bytes:
        return compute_skill_bound_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )

    def compute_typed_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
    ) -> bytes:
        return compute_typed_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=int(action_type),
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )

    def compute_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        policy_epoch: int = 0,
    ) -> bytes:
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .get_function_by_signature(_COMPUTE_MSG_HASH_5_SIG)(
                        proposal_hash, model_id, nonce, prompt, policy_epoch
                    )
                    .call()
                )
            )
        )

    def compute_skill_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
    ) -> bytes:
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .get_function_by_signature(_COMPUTE_MSG_HASH_6_SIG)(
                        proposal_hash, model_id, nonce, prompt, skill_id, skill_hash
                    )
                    .call()
                )
            )
        )

    def compute_typed_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
    ) -> bytes:
        return bytes(
            self._rpc.execute(
                lambda w3: (
                    self._contract_for(w3)
                    .functions.computeTypedMessageHash(
                        proposal_hash,
                        model_id,
                        nonce,
                        prompt,
                        int(action_type),
                        dapp_name,
                        skill_hash,
                    )
                    .call()
                )
            )
        )

    def sign_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
        policy_epoch: int = 0,
    ) -> SignedActionRequest:
        """Assina uma requisição S1 impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            policy_epoch=policy_epoch,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
            policy_epoch=policy_epoch,
        )

    def sign_skill_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> SignedSkillActionRequest:
        """Assina uma requisição Stage 3 skill-bound impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_skill_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedSkillActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )

    def sign_typed_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> SignedTypedActionRequest:
        """Assina uma requisição Stage 3 `executeTypedAction` impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_typed_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedTypedActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_hash=skill_hash,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )

    def _check_safety_plane(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signature_scheme: bytes,
        pubkey: bytes,
    ) -> tuple[bool, bytes]:
        """Executa o portão G1 (`SafetyPlane.evaluateAction`) em modo fail-closed."""
        if self.safety_plane is None:
            return True, ReasonCodes.APPROVED
        signer_key = compute_signer_key(signature_scheme, pubkey)
        try:
            allowed, reason_code = self.safety_plane.evaluate_action(
                proposal_hash, model_id, signer_key
            )
        except Exception:
            return False, ReasonCodes.REJECTED_INDETERMINATE
        return bool(allowed), bytes(reason_code)

    @staticmethod
    def _rejected_gate_result(reason_code: bytes) -> GateExecutionResult:
        zero = b"\x00" * 32
        return GateExecutionResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=zero,
            chat_seed=zero,
            reply_hash=zero,
            reply=b"",
        )

    @staticmethod
    def _rejected_typed_result(reason_code: bytes) -> TypedGateExecutionResult:
        zero = b"\x00" * 32
        return TypedGateExecutionResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=zero,
            chat_seed=zero,
            reply_hash=zero,
            reply=b"",
            skill_hash=zero,
        )

    def encode_execute_action(self, request: SignedActionRequest | SignedSkillActionRequest) -> str:
        """Codifica calldata S1 para `ActionGate.executeAction` (8 ou 10 campos com skill)."""
        if isinstance(request, SignedSkillActionRequest):
            fn = self.contract.get_function_by_signature(_EXECUTE_ACTION_SKILL_SIG)
            return str(
                fn(
                    request.proposal_hash,
                    request.model_id,
                    request.nonce,
                    request.prompt,
                    request.skill_id,
                    request.skill_hash,
                    request.signature,
                    request.pubkey,
                    request.signature_scheme,
                )._encode_transaction_data()
            )
        fn = self.contract.get_function_by_signature(_EXECUTE_ACTION_8_SIG)
        return str(
            fn(
                request.proposal_hash,
                request.model_id,
                request.nonce,
                request.prompt,
                request.signature,
                request.pubkey,
                request.signature_scheme,
                request.policy_epoch,
            )._encode_transaction_data()
        )

    def execute_action_call(self, request: SignedActionRequest) -> GateExecutionResult:
        """Executa `ActionGate.executeAction` (8 argumentos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_gate_result(safety_reason)

        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = self._rpc.execute(
            lambda w3: (
                self._contract_for(w3)
                .get_function_by_signature(_EXECUTE_ACTION_8_SIG)(
                    request.proposal_hash,
                    request.model_id,
                    request.nonce,
                    request.prompt,
                    request.signature,
                    request.pubkey,
                    request.signature_scheme,
                    request.policy_epoch,
                )
                .call()
            )
        )
        return GateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
        )

    def execute_skill_action_call(self, request: SignedSkillActionRequest) -> GateExecutionResult:
        """Executa `ActionGate.executeAction` skill-bound (10 campos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_gate_result(safety_reason)

        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = self._rpc.execute(
            lambda w3: (
                self._contract_for(w3)
                .get_function_by_signature(_EXECUTE_ACTION_SKILL_SIG)(
                    request.proposal_hash,
                    request.model_id,
                    request.nonce,
                    request.prompt,
                    request.skill_id,
                    request.skill_hash,
                    request.signature,
                    request.pubkey,
                    request.signature_scheme,
                )
                .call()
            )
        )
        return GateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
        )

    def compute_request_v2_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        capability_flags: int = 0,
        skill_id: bytes = b"\x00" * 32,
        skill_hash: bytes = b"\x00" * 32,
        action_type: ActionType = ActionType.CHAT,
        dapp_name: str = "",
        proof_scheme_id: bytes = b"\x00" * 32,
        workload_id: bytes = b"\x00" * 32,
        action_scope: bytes = b"\x00" * 32,
        plan_id: bytes = b"\x00" * 32,
        step_index: int = 0,
        parent_receipt_hash: bytes = b"\x00" * 32,
        policy_epoch: int = 0,
        prereg_manifest_digest: bytes = b"\x00" * 32,
    ) -> bytes:
        return compute_request_v2_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
            workload_id=workload_id,
            action_scope=action_scope,
            plan_id=plan_id,
            step_index=step_index,
            parent_receipt_hash=parent_receipt_hash,
            policy_epoch=policy_epoch,
            prereg_manifest_digest=prereg_manifest_digest,
        )

    def sign_request_v2(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags: int = 0,
        skill_id: bytes = b"\x00" * 32,
        skill_hash: bytes = b"\x00" * 32,
        action_type: ActionType = ActionType.CHAT,
        dapp_name: str = "",
        proof_scheme_id: bytes = b"\x00" * 32,
        workload_id: bytes = b"\x00" * 32,
        proof_envelope: bytes = b"",
        proof_public_inputs: tuple[bytes, ...] = (),
        tee_attestation: bytes = b"",
        dual_factor: tuple[
            tuple[int, int],
            tuple[tuple[int, int], tuple[int, int]],
            tuple[int, int],
            tuple[int, int],
            bytes,
            bytes,
        ] = ((0, 0), ((0, 0), (0, 0)), (0, 0), (0, 0), b"\x00" * 32, b""),
        action_scope: bytes = b"\x00" * 32,
        plan_id: bytes = b"\x00" * 32,
        step_index: int = 0,
        parent_receipt_hash: bytes = b"\x00" * 32,
        policy_epoch: int = 0,
        prereg_manifest_digest: bytes = b"\x00" * 32,
    ) -> SignedActionRequestV2:
        """Assina uma requisição S1 versionada (`executeRequestV2`) impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_request_v2_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
            workload_id=workload_id,
            action_scope=action_scope,
            plan_id=plan_id,
            step_index=step_index,
            parent_receipt_hash=parent_receipt_hash,
            policy_epoch=policy_epoch,
            prereg_manifest_digest=prereg_manifest_digest,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedActionRequestV2(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
            workload_id=workload_id,
            proof_envelope=proof_envelope,
            proof_public_inputs=proof_public_inputs,
            tee_attestation=tee_attestation,
            dual_factor=dual_factor,
            action_scope=action_scope,
            plan_id=plan_id,
            step_index=step_index,
            parent_receipt_hash=parent_receipt_hash,
            policy_epoch=policy_epoch,
            prereg_manifest_digest=prereg_manifest_digest,
        )

    def encode_execute_request_v2(self, request: SignedActionRequestV2) -> str:
        """Codifica calldata S1 para `ActionGate.executeRequestV2(ActionRequestV2)`."""
        fn = self.contract.functions.executeRequestV2(request.as_contract_tuple())
        return str(fn._encode_transaction_data())

    def execute_request_v2_call(self, request: SignedActionRequestV2) -> GateExecutionResult:
        """Executa `ActionGate.executeRequestV2(ActionRequestV2)` via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_gate_result(safety_reason)

        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = self._rpc.execute(
            lambda w3: (
                self._contract_for(w3)
                .functions.executeRequestV2(request.as_contract_tuple())
                .call()
            )
        )
        return GateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
        )

    def execute_typed_action_call(
        self, request: SignedTypedActionRequest
    ) -> TypedGateExecutionResult:
        """Executa `ActionGate.executeTypedAction` (11 campos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_typed_result(safety_reason)

        req_tuple = (
            request.proposal_hash,
            request.model_id,
            request.nonce,
            request.prompt,
            request.signature,
            request.pubkey,
            request.signature_scheme,
            int(request.action_type),
            request.dapp_name,
            request.skill_hash,
        )
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply, skill_hash = (
            self._rpc.execute(
                lambda w3: self._contract_for(w3).functions.executeTypedAction(req_tuple).call()
            )
        )
        return TypedGateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
            skill_hash=bytes(skill_hash),
        )

    def build_receipt(
        self,
        *,
        request: SignedActionRequest,
        result: GateExecutionResult,
        model_address: str,
        model_name: str | None = None,
        seed_salt: bytes | None = None,
        model_registry_address: str | None = None,
    ) -> Stage0Receipt:
        if not result.approved:
            raise ValueError("Não é possível construir recibo S3 a partir de execução rejeitada")
        return Stage0Receipt(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            model_address=Web3.to_checksum_address(model_address),
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            nonce=request.nonce,
            prompt=request.prompt,
            reply=result.reply,
            chat_seed=result.chat_seed,
            reply_hash=result.reply_hash,
            receipt_hash=result.receipt_hash,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            signature_scheme=request.signature_scheme,
            model_name=model_name,
            seed_salt=seed_salt,
            model_registry_address=model_registry_address,
        )
