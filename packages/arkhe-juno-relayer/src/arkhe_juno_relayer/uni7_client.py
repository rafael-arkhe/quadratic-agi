"""Cliente somente-leitura fixado na testnet Juno `uni-7` (`agent-registry` `codeId 69`),
com adaptador EVM orientado por ABIs canônicas (`ActionGate.json` e `Uni7BridgeReceiver.json`).

Consolida a leitura fail-closed da Fase 4 para os contratos `agent-registry` (`codeId 69`),
`task-ledger` e `escrow` na Juno `uni-7`:
- Rejeita `juno-1` (mainnet) ou qualquer `chain_id != "uni-7"` em tempo de configuração
  e na verificação de `/cosmos/base/tendermint/v1beta1/node_info`.
- Verifica o `code_id` pinado via `/cosmwasm/wasm/v1/contract/{address}` antes de confiar
  em qualquer consulta smart de `agent-registry`, `task-ledger` ou `escrow`.
- Exige campo `active` booleano explícito (sem fallback fail-open).
- Reutiliza `keccak256` e `keccak256_hex` de `arkhe_juno_relayer.crypto`.
- Consome exclusivamente ABIs JSON publicadas pelo `arkhe-chain` (`ActionGate.json` e
  `Uni7BridgeReceiver.json`), sem duplicar contratos Solidity.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

import httpx

from .crypto import keccak256, keccak256_hex
from .juno_skill_mcp import EvmRpcTransport, HttpEvmRpcTransport, strict_json_loads
from .transport import (
    MAX_RPC_RESPONSE_BYTES,
    read_bounded_httpx_response,
    validate_rpc_url,
)

PINNED_JUNO_CHAIN_ID = "uni-7"
PINNED_AGENT_REGISTRY_CODE_ID = 69
FORBIDDEN_JUNO_CHAIN_IDS = frozenset({"juno-1"})
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
UNI7_SOURCE_CHAIN_ID = keccak256_hex(PINNED_JUNO_CHAIN_ID.encode("utf-8"))
UNI7_BRIDGE_DOMAIN_TAG = keccak256_hex(b"ARKHE_UNI7_MODEL_PROMOTION_BRIDGE_V1")
REJECTED_NO_MANDATE = "REJECTED_NO_MANDATE"

TRUST_FIXED_POINT_SCALE = 1_000_000
SECONDS_PER_DAY = 86_400
_WAD = 10**18
_E_WAD = 2_718_281_828_459_045_235
_MAX_DECAY_EXPONENT_FP = 20_000_000
_ZERO_BYTES32 = "0x" + ("00" * 32)
_ZERO_ADDRESS = "0x" + ("00" * 20)

# Disciplina epistêmica `τ` e proveniência ACAL alinhadas ao `acal-ipc/v2`
# (`arkhe-chain:cognition/arkhe-cognition-bridge/src/acal.rs`) e `ActionGate.sol`.
ACAL_TAU_LABEL_TO_CODE: dict[str, int] = {
    "CONFIRMADO": 0,
    "REPORTADO": 1,
    "DERIVADO": 2,
    "HIPÓTESE": 3,
    "NÃO ENCONTRADO": 4,
}
ACAL_VALID_PROVENANCES: frozenset[str] = frozenset({"hardware_attested", "in_memory_simulation"})
ACAL_PHENOMENAL_KEYWORDS: tuple[str, ...] = (
    "sentien",
    "sencien",
    "senciênc",
    "qualia",
    "phenomenal",
    "fenomenal",
    "conscious",
    "consciênc",
    "conscienc",
    "subjective_experience",
    "experiência subjetiva",
    "phi_claim",
    "integrated_information",
)
_PROMOTION_PAYLOAD_TUPLE_SIG = (
    "(bytes32,bytes32,uint256,address,uint64,bytes32,string,string,"
    "address,bytes32,bytes32,bytes32,uint64,bool,bool,bool)"
)
_PROMOTION_PAYLOAD_COMPONENT_TYPES: tuple[str, ...] = (
    "bytes32",
    "bytes32",
    "uint256",
    "address",
    "uint64",
    "bytes32",
    "string",
    "string",
    "address",
    "bytes32",
    "bytes32",
    "bytes32",
    "uint64",
    "bool",
    "bool",
    "bool",
)


class Uni7Error(RuntimeError):
    """Erro base fail-closed do cliente somente-leitura Juno `uni-7`."""


class Uni7ScopeError(Uni7Error):
    """Erro fail-closed quando `chain_id` ou `codeId` viola o escopo piloto `uni-7`."""


class Uni7QueryError(Uni7Error):
    """Erro fail-closed ao consultar, validar ou codificar estado da Juno `uni-7` / AGIEVM."""


class Uni7MandateError(Uni7Error):
    """Erro fail-closed quando o mandato DAODAO + Agents DAO está ausente, inativo ou expirado."""

    def __init__(
        self,
        message: str = "Mandato DAODAO + Agents DAO ausente, inativo ou expirado.",
        *,
        reason_code: str = REJECTED_NO_MANDATE,
    ) -> None:
        formatted = message if reason_code in message else f"{reason_code}: {message}"
        super().__init__(formatted)
        self.reason_code = reason_code


@runtime_checkable
class Uni7HttpTransport(Protocol):
    """Protocolo mínimo de transporte HTTP GET JSON somente-leitura para a LCD `uni-7`."""

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        """Executa GET na URL informada e retorna o objeto JSON decodificado."""
        ...


HttpGetJson = Callable[[str, float], Mapping[str, Any]]


class UrllibUni7HttpTransport:
    """Transporte padrão read-only com pool de conexões HTTP persistente (`httpx.Client`)."""

    def __init__(
        self,
        *,
        timeout_secs: float = 5.0,
        max_connections: int = 16,
        max_keepalive_connections: int = 8,
        client: httpx.Client | None = None,
    ) -> None:
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                headers={
                    "Accept": "application/json",
                    "User-Agent": "arkhe-juno-relayer-uni7-readonly/1.0",
                },
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=max_keepalive_connections,
                ),
                timeout=timeout_secs,
                follow_redirects=False,
                trust_env=False,
            )
            self._owns_client = True

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> UrllibUni7HttpTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        try:
            validated_url = validate_rpc_url(url)
            with self._client.stream(
                "GET",
                validated_url,
                timeout=timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
        except (httpx.HTTPError, OSError, TimeoutError, ValueError, RuntimeError) as exc:
            raise Uni7QueryError(f"Falha ao consultar endpoint REST uni-7 '{url}': {exc}") from exc
        try:
            parsed = strict_json_loads(raw)
        except json.JSONDecodeError as exc:
            raise Uni7QueryError(
                f"Resposta JSON inválida do endpoint uni-7 '{url}': {exc}"
            ) from exc
        if not isinstance(parsed, Mapping):
            raise Uni7QueryError("Resposta REST uni-7 deve ser um objeto JSON.")
        return parsed


def _parse_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool):
        raise Uni7QueryError(f"Campo '{field_name}' inválido (booleano): {value!r}.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        raise Uni7QueryError(f"Campo '{field_name}' deve ser inteiro não negativo: {value!r}.")
    if parsed < 0:
        raise Uni7QueryError(f"Campo '{field_name}' não pode ser negativo: {parsed}.")
    return parsed


def _parse_strict_bool(mapping: Mapping[str, Any], field_name: str) -> bool:
    if field_name not in mapping:
        raise Uni7QueryError(
            f"Campo booleano obrigatório '{field_name}' ausente na resposta uni-7."
        )
    value = mapping[field_name]
    if not isinstance(value, bool):
        raise Uni7QueryError(
            f"Campo '{field_name}' deve ser booleano explícito, obtido {type(value).__name__}: {value!r}."
        )
    return value


def _validate_positive_code_id(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise Uni7ScopeError(
            f"'{field_name}' deve ser um inteiro positivo pinado, obtido {value!r}."
        )
    return value


def _reject_phenomenal_claim(value: str, field_name: str) -> None:
    lowered = value.lower()
    for keyword in ACAL_PHENOMENAL_KEYWORDS:
        if keyword in lowered:
            raise Uni7QueryError(
                f"Alegação fenomenal proibida detectada em '{field_name}' (marcador '{keyword}')."
            )


def _validate_acal_evidence_and_tau(
    evidence_digest: Any,
    tau_label: Any,
    provenance: Any,
    *,
    allow_unverified_tau: bool = False,
) -> tuple[str, str, str, int]:
    """Valida em modo fail-closed o digest funcional ACAL, a proveniência e o rótulo `τ`."""
    if not isinstance(evidence_digest, (str, bytes, bytearray)) or (
        isinstance(evidence_digest, str) and not evidence_digest.strip()
    ):
        raise Uni7QueryError(
            "evidence_digest ACAL obrigatório ausente: confiança elevada sem evidência funcional ancorada é rejeitada."
        )
    if isinstance(evidence_digest, str):
        _reject_phenomenal_claim(evidence_digest, "evidence_digest")
    norm_digest = _normalize_bytes32(evidence_digest, "evidence_digest")
    if norm_digest == _ZERO_BYTES32:
        raise Uni7QueryError(
            "evidence_digest ACAL não pode ser nulo (0x00..00): confiança sem evidência verificável rejeitada."
        )

    if not isinstance(tau_label, str) or not tau_label.strip():
        raise Uni7QueryError("tau_label ACAL obrigatório ausente ou inválido.")
    norm_tau = tau_label.strip()
    _reject_phenomenal_claim(norm_tau, "tau_label")
    if norm_tau not in ACAL_TAU_LABEL_TO_CODE:
        raise Uni7QueryError(
            f"tau_label ACAL desconhecido: {tau_label!r}. Esperado um de {sorted(ACAL_TAU_LABEL_TO_CODE)}."
        )

    if not isinstance(provenance, str) or not provenance.strip():
        raise Uni7QueryError(
            "provenance ACAL obrigatória ausente: esperado 'hardware_attested' ou 'in_memory_simulation'."
        )
    norm_prov = provenance.strip()
    _reject_phenomenal_claim(norm_prov, "provenance")
    if norm_prov not in ACAL_VALID_PROVENANCES:
        raise Uni7QueryError(
            f"provenance ACAL inválida: {provenance!r}. Esperado 'hardware_attested' ou 'in_memory_simulation'."
        )

    if norm_tau == "CONFIRMADO" and norm_prov != "hardware_attested":
        raise Uni7QueryError(
            f"Disciplina τ violada: tau_label 'CONFIRMADO' exige provenance 'hardware_attested', obtido {norm_prov!r}."
        )
    if norm_prov == "in_memory_simulation" and norm_tau not in ("DERIVADO", "HIPÓTESE"):
        raise Uni7QueryError(
            f"Disciplina τ violada: provenance 'in_memory_simulation' permite apenas DERIVADO ou HIPÓTESE, obtido {norm_tau!r}."
        )
    if not allow_unverified_tau and norm_tau in ("HIPÓTESE", "NÃO ENCONTRADO"):
        raise Uni7QueryError(
            f"Disciplina τ violada: tau_label {norm_tau!r} não pode autorizar confiança atestada no ActionGate."
        )

    return norm_digest, norm_tau, norm_prov, ACAL_TAU_LABEL_TO_CODE[norm_tau]


def _normalize_bytes32(value: str | bytes, field_name: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 32:
            raise Uni7QueryError(f"{field_name} deve ter exatamente 32 bytes, obtido {len(raw)}.")
        return "0x" + raw.hex()
    if not isinstance(value, str):
        raise Uni7QueryError(f"{field_name} deve ser string hexadecimal ou bytes.")
    cleaned = value.strip().lower().removeprefix("0x")
    if len(cleaned) != 64:
        raise Uni7QueryError(
            f"{field_name} hexadecimal deve ter 64 dígitos, obtido {len(cleaned)}."
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise Uni7QueryError(f"{field_name} contém hexadecimal inválido: {exc}") from exc
    return "0x" + cleaned


def _normalize_evm_address(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise Uni7QueryError(f"{field_name} deve ser endereço EVM hexadecimal.")
    cleaned = value.strip().lower()
    if not cleaned.startswith("0x") or len(cleaned) != 42:
        raise Uni7QueryError(f"Endereço EVM inválido para {field_name}: {value!r}")
    try:
        bytes.fromhex(cleaned[2:])
    except ValueError as exc:
        raise Uni7QueryError(
            f"Endereço EVM com hexadecimal inválido para {field_name}: {exc}"
        ) from exc
    return cleaned


def _normalize_raw_bytes(value: bytes | bytearray | str, field_name: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        cleaned = value.strip().lower().removeprefix("0x")
        if len(cleaned) % 2 != 0:
            raise Uni7QueryError(f"{field_name} hexadecimal deve ter comprimento par.")
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise Uni7QueryError(f"{field_name} contém hexadecimal inválido: {exc}") from exc
    raise Uni7QueryError(f"{field_name} deve ser bytes ou string hexadecimal.")


def _abi_word_uint(value: int, bits: int, field_name: str) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Uni7QueryError(f"{field_name} deve ser inteiro uint{bits}, obtido {value!r}.")
    if value < 0 or value >= (1 << bits):
        raise Uni7QueryError(f"{field_name} fora do intervalo uint{bits}: {value}.")
    return value.to_bytes(32, "big")


def _abi_word_bytes32(value: str | bytes, field_name: str) -> bytes:
    return bytes.fromhex(_normalize_bytes32(value, field_name)[2:])


def _abi_word_address(value: str, field_name: str) -> bytes:
    addr = _normalize_evm_address(value, field_name)
    return (b"\x00" * 12) + bytes.fromhex(addr[2:])


def _abi_word_bool(value: bool, field_name: str) -> bytes:
    if not isinstance(value, bool):
        raise Uni7QueryError(f"{field_name} deve ser booleano explícito, obtido {value!r}.")
    return (1 if value else 0).to_bytes(32, "big")


def _abi_encode_dynamic_bytes(raw: bytes) -> bytes:
    padded_len = ((len(raw) + 31) // 32) * 32
    return len(raw).to_bytes(32, "big") + raw.ljust(padded_len, b"\x00")


def compute_effective_trust_fp(
    trust_score: int,
    lambda_per_day: int,
    elapsed_days: int,
) -> int:
    """Calcula `effective_trust = trust_score * exp(-lambda * days)` em ponto fixo `1e6`.

    Implementação inteira determinística em paridade exata com `ActionGate.computeEffectiveTrust`
    (aritmética interna `1e18` usando `1 / exp(x)` para monotonicidade estrita).
    """
    if trust_score < 0 or trust_score > TRUST_FIXED_POINT_SCALE:
        raise ValueError(
            f"trust_score fora do intervalo [0, {TRUST_FIXED_POINT_SCALE}]: {trust_score}"
        )
    if lambda_per_day < 0 or elapsed_days < 0:
        raise ValueError("lambda_per_day e elapsed_days devem ser não negativos.")
    if trust_score == 0:
        return 0
    if lambda_per_day == 0 or elapsed_days == 0:
        return trust_score
    if elapsed_days > _MAX_DECAY_EXPONENT_FP // lambda_per_day:
        return 0
    x_fp = lambda_per_day * elapsed_days
    if x_fp >= _MAX_DECAY_EXPONENT_FP:
        return 0

    k = x_fp // TRUST_FIXED_POINT_SCALE
    r_fp = x_fp % TRUST_FIXED_POINT_SCALE
    r_wad = r_fp * 10**12

    exp_r_wad = _WAD
    term = _WAD
    for i in range(1, 13):
        term = (term * r_wad) // (i * _WAD)
        exp_r_wad += term

    exp_k_wad = _WAD
    for _ in range(k):
        exp_k_wad = (exp_k_wad * _E_WAD) // _WAD

    exp_x_wad = (exp_k_wad * exp_r_wad) // _WAD
    if exp_x_wad <= _WAD:
        return trust_score
    return (trust_score * _WAD) // exp_x_wad


@dataclass(frozen=True)
class Uni7ClientConfig:
    """Configuração imutável do cliente somente-leitura fixado em `uni-7` e `codeId 69`."""

    agent_registry_address: str
    task_ledger_escrow_address: str
    chain_id: str = PINNED_JUNO_CHAIN_ID
    agent_registry_code_id: int = PINNED_AGENT_REGISTRY_CODE_ID
    task_ledger_escrow_code_id: int | None = None
    task_ledger_address: str | None = None
    task_ledger_code_id: int | None = None
    escrow_address: str | None = None
    escrow_code_id: int | None = None
    metacognitive_gate_address: str | None = None
    rest_endpoint: str = "https://lcd.uni.junonetwork.io"
    timeout_secs: float = 5.0
    verification_cache_ttl_secs: float = 300.0

    def __post_init__(self) -> None:
        normalized_chain = self.chain_id.strip()
        if normalized_chain in FORBIDDEN_JUNO_CHAIN_IDS or normalized_chain != PINNED_JUNO_CHAIN_ID:
            raise Uni7ScopeError(
                f"Cadeia '{self.chain_id}' rejeitada: piloto restrito estritamente a "
                f"'{PINNED_JUNO_CHAIN_ID}' (mainnet 'juno-1' bloqueada)."
            )
        if (
            isinstance(self.agent_registry_code_id, bool)
            or not isinstance(self.agent_registry_code_id, int)
            or self.agent_registry_code_id != PINNED_AGENT_REGISTRY_CODE_ID
        ):
            raise Uni7ScopeError(
                f"agent-registry codeId {self.agent_registry_code_id!r} rejeitado: "
                f"o piloto exige estritamente codeId {PINNED_AGENT_REGISTRY_CODE_ID}."
            )
        if self.task_ledger_escrow_code_id is not None:
            _validate_positive_code_id(
                self.task_ledger_escrow_code_id, "task_ledger_escrow_code_id"
            )
        if self.task_ledger_code_id is not None:
            _validate_positive_code_id(self.task_ledger_code_id, "task_ledger_code_id")
        if self.escrow_code_id is not None:
            _validate_positive_code_id(self.escrow_code_id, "escrow_code_id")
        if not self.agent_registry_address.strip():
            raise Uni7ScopeError("agent_registry_address não pode ser vazio.")
        if not self.task_ledger_escrow_address.strip():
            raise Uni7ScopeError("task_ledger_escrow_address não pode ser vazio.")
        if self.task_ledger_address is not None and not self.task_ledger_address.strip():
            raise Uni7ScopeError("task_ledger_address não pode ser vazio quando informado.")
        if self.escrow_address is not None and not self.escrow_address.strip():
            raise Uni7ScopeError("escrow_address não pode ser vazio quando informado.")
        if not self.rest_endpoint.strip():
            raise Uni7ScopeError("rest_endpoint não pode ser vazio.")
        try:
            validate_rpc_url(self.rest_endpoint)
        except ValueError as exc:
            raise Uni7ScopeError(
                f"rest_endpoint inválido para Juno uni-7: {self.rest_endpoint!r} ({exc})"
            ) from exc
        lowered_url = self.rest_endpoint.lower()
        for forbidden in FORBIDDEN_JUNO_CHAIN_IDS:
            if forbidden in lowered_url:
                raise Uni7ScopeError(
                    f"Endpoint mainnet '{forbidden}' proibido no piloto uni-7: "
                    f"{self.rest_endpoint!r}."
                )
        if (
            isinstance(self.timeout_secs, bool)
            or not isinstance(self.timeout_secs, (int, float))
            or self.timeout_secs <= 0
        ):
            raise Uni7QueryError("timeout_secs deve ser positivo.")
        if (
            isinstance(self.verification_cache_ttl_secs, bool)
            or not isinstance(self.verification_cache_ttl_secs, (int, float))
            or not math.isfinite(self.verification_cache_ttl_secs)
            or self.verification_cache_ttl_secs < 0
        ):
            raise Uni7QueryError("verification_cache_ttl_secs deve ser finito e não negativo.")


@dataclass(frozen=True)
class Uni7AgentTrustRecord:
    """Registro de confiança lido do contrato `agent-registry` (`codeId 69`) na `uni-7`."""

    agent_id: str
    active: bool
    revoked: bool
    trust_score: int
    last_updated_at: int
    evidence_digest: str | None = None
    tau_label: str | None = None
    provenance: str | None = None
    chain_id: str = PINNED_JUNO_CHAIN_ID
    code_id: int = PINNED_AGENT_REGISTRY_CODE_ID

    def effective_trust(self, lambda_per_day: int, now_secs: int | None = None) -> int:
        """Calcula a confiança efetiva decaída em ponto fixo `1e6` até `now_secs`."""
        now = int(time.time()) if now_secs is None else int(now_secs)
        elapsed_days = (
            (now - self.last_updated_at) // SECONDS_PER_DAY if now > self.last_updated_at else 0
        )
        return compute_effective_trust_fp(self.trust_score, lambda_per_day, elapsed_days)


@dataclass(frozen=True)
class Uni7EscrowRecord:
    """Registro de escrow/disputa lido do contrato `task-ledger`/`escrow` na `uni-7`."""

    agent_id: str
    proposal_id: str
    escrow_amount: int
    disputed: bool
    slashed: bool
    active: bool
    code_id: int = 0
    chain_id: str = PINNED_JUNO_CHAIN_ID


@dataclass(frozen=True)
class Uni7TaskLedgerRecord:
    """Registro de tarefa lido do contrato `task-ledger` na Juno `uni-7`."""

    task_id: str
    status: str
    assignee: str | None
    escrow_id: str | None
    active: bool
    code_id: int
    chain_id: str = PINNED_JUNO_CHAIN_ID
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Uni7EscrowDetailRecord:
    """Registro de custódia lido do contrato `escrow` na Juno `uni-7`."""

    escrow_id: str
    status: str
    amount: int
    denom: str
    payer: str | None
    payee: str | None
    active: bool
    code_id: int
    chain_id: str = PINNED_JUNO_CHAIN_ID
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Uni7AgentTelemetry:
    """Instantâneo consolidado somente-leitura da `uni-7` para orquestração e telemetria."""

    agent: Uni7AgentTrustRecord
    escrow: Uni7EscrowRecord
    effective_trust_score: int
    lambda_per_day: int
    observed_at: int


class _CallableTransportAdapter:
    def __init__(self, fn: HttpGetJson) -> None:
        self._fn = fn

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        return self._fn(url, timeout_secs)


class Uni7ReadOnlyClient:
    """Cliente somente-leitura fail-closed para `agent-registry` (`codeId 69`), `task-ledger` e `escrow` na `uni-7`."""

    def __init__(
        self,
        config: Uni7ClientConfig,
        *,
        transport: Uni7HttpTransport | HttpGetJson | None = None,
    ) -> None:
        self.config = config
        self._owns_transport = transport is None
        if transport is None:
            self._transport: Uni7HttpTransport = UrllibUni7HttpTransport(
                timeout_secs=config.timeout_secs
            )
        elif isinstance(transport, Uni7HttpTransport):
            self._transport = transport
        elif callable(transport):
            self._transport = _CallableTransportAdapter(transport)
        else:
            raise Uni7QueryError(
                f"Transporte uni-7 inválido: esperado Uni7HttpTransport ou callable, recebido {type(transport).__name__}."
            )
        self._cache_lock = threading.Lock()
        self._chain_verify_lock = threading.Lock()
        self._verified_chain_at: float | None = None
        self._verified_code_ids: dict[str, int] = {}
        self._verified_code_id_at: dict[str, float] = {}

    def close(self) -> None:
        """Fecha o transporte HTTP interno quando criado pelo próprio cliente."""
        if self._owns_transport and hasattr(self._transport, "close"):
            self._transport.close()

    def __enter__(self) -> Uni7ReadOnlyClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _base_url(self) -> str:
        return self.config.rest_endpoint.rstrip("/")

    def verify_chain_id(self) -> str:
        """Consulta `node_info` e exige que o nó remoto responda estritamente `network == 'uni-7'`."""
        ttl = self.config.verification_cache_ttl_secs
        if ttl > 0:
            with self._cache_lock:
                if (
                    self._verified_chain_at is not None
                    and (time.monotonic() - self._verified_chain_at) < ttl
                ):
                    return PINNED_JUNO_CHAIN_ID

        with self._chain_verify_lock:
            if ttl > 0:
                with self._cache_lock:
                    if (
                        self._verified_chain_at is not None
                        and (time.monotonic() - self._verified_chain_at) < ttl
                    ):
                        return PINNED_JUNO_CHAIN_ID

            url = f"{self._base_url()}/cosmos/base/tendermint/v1beta1/node_info"
            payload = self._transport.get_json(url, self.config.timeout_secs)
            node_info = payload.get("default_node_info")
            if not isinstance(node_info, Mapping):
                raise Uni7ScopeError("Resposta node_info sem objeto 'default_node_info'.")

            network = node_info.get("network")
            if not isinstance(network, str) or network != PINNED_JUNO_CHAIN_ID:
                raise Uni7ScopeError(
                    f"Chain ID divergente no endpoint: esperado '{PINNED_JUNO_CHAIN_ID}', "
                    f"obtido {network!r}."
                )
            if ttl > 0:
                with self._cache_lock:
                    self._verified_chain_at = time.monotonic()
            return network

    def verify_contract_code_id(self, contract_address: str, expected_code_id: int) -> int:
        """Confirma via `node_info` + `contract_info` que o contrato usa estritamente `expected_code_id` em `uni-7`."""
        expected = _validate_positive_code_id(expected_code_id, "expected_code_id")
        self.verify_chain_id()

        ttl = self.config.verification_cache_ttl_secs
        if ttl > 0:
            now = time.monotonic()
            with self._cache_lock:
                cached_code_id = self._verified_code_ids.get(contract_address)
                cached_at = self._verified_code_id_at.get(contract_address)
                if cached_code_id is not None and cached_at is not None and (now - cached_at) < ttl:
                    if cached_code_id != expected:
                        raise Uni7ScopeError(
                            f"Contrato '{contract_address}' possui codeId {cached_code_id}, "
                            f"divergente do codeId pinado {expected}."
                        )
                    return cached_code_id

        encoded_addr = quote(contract_address, safe="")
        url = f"{self._base_url()}/cosmwasm/wasm/v1/contract/{encoded_addr}"
        response = self._transport.get_json(url, self.config.timeout_secs)
        contract_info = response.get("contract_info")
        if not isinstance(contract_info, Mapping) or "code_id" not in contract_info:
            raise Uni7QueryError(
                f"Resposta de contract_info da uni-7 para '{contract_address}' não contém 'contract_info.code_id'."
            )
        actual_code_id = _parse_non_negative_int(contract_info["code_id"], "code_id")
        if actual_code_id != expected:
            raise Uni7ScopeError(
                f"Contrato '{contract_address}' possui codeId {actual_code_id}, "
                f"divergente do codeId pinado {expected}."
            )
        if ttl > 0:
            with self._cache_lock:
                self._verified_code_ids[contract_address] = actual_code_id
                self._verified_code_id_at[contract_address] = time.monotonic()
        return actual_code_id

    def verify_agent_registry_code_id(self) -> int:
        """Confirma que `agent-registry` está na `uni-7` e usa estritamente `codeId 69`."""
        return self.verify_contract_code_id(
            self.config.agent_registry_address,
            PINNED_AGENT_REGISTRY_CODE_ID,
        )

    def _query_smart(
        self,
        contract_addr: str,
        query_payload: Mapping[str, Any],
        *,
        expected_code_id: int,
    ) -> Mapping[str, Any]:
        self.verify_contract_code_id(contract_addr, expected_code_id)
        canonical = json.dumps(
            query_payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        encoded = quote(base64.b64encode(canonical).decode("ascii"), safe="")
        encoded_addr = quote(contract_addr, safe="")
        url = f"{self._base_url()}/cosmwasm/wasm/v1/contract/{encoded_addr}/smart/{encoded}"
        response = self._transport.get_json(url, self.config.timeout_secs)
        data = response.get("data")
        if not isinstance(data, Mapping):
            raise Uni7QueryError(
                f"Smart query para '{contract_addr}' retornou payload 'data' inválido."
            )
        return data

    def read_agent_trust(self, agent_id: str) -> Uni7AgentTrustRecord:
        """Lê o registro de confiança de `agent_id` no `agent-registry` (`codeId 69`) da `uni-7`."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise Uni7QueryError("agent_id não pode ser vazio.")

        data = self._query_smart(
            self.config.agent_registry_address,
            {"get_agent": {"agent_id": agent_id}},
            expected_code_id=PINNED_AGENT_REGISTRY_CODE_ID,
        )
        record = data.get("agent") if isinstance(data.get("agent"), Mapping) else data

        trust_score = _parse_non_negative_int(record.get("trust_score"), "trust_score")
        raw_ts = (
            record["last_updated_at"]
            if "last_updated_at" in record
            else record.get("last_verified_at")
        )
        last_updated_at = _parse_non_negative_int(raw_ts, "last_updated_at")
        active = _parse_strict_bool(record, "active")
        revoked = _parse_strict_bool(record, "revoked")
        returned_agent_id = record.get("agent_id")
        if not isinstance(returned_agent_id, str) or returned_agent_id != agent_id:
            raise Uni7QueryError(
                f"Inconsistência de agent_id: esperado '{agent_id}', obtido {returned_agent_id!r}."
            )
        if trust_score > TRUST_FIXED_POINT_SCALE:
            raise Uni7QueryError(
                f"trust_score fora da escala 1e6 [0, {TRUST_FIXED_POINT_SCALE}]: {trust_score}"
            )

        _reject_phenomenal_claim(returned_agent_id, "agent_id")
        functional_evidence = record.get("functional_evidence")
        ev_map = functional_evidence if isinstance(functional_evidence, Mapping) else {}
        raw_digest = (
            record.get("evidence_digest")
            if "evidence_digest" in record
            else record.get("functional_evidence_digest", ev_map.get("evidence_digest"))
        )
        raw_tau = record.get("tau_label", ev_map.get("tau_label"))
        raw_prov = record.get("provenance", ev_map.get("provenance"))
        norm_digest, norm_tau, norm_prov, _tau_code = _validate_acal_evidence_and_tau(
            raw_digest,
            raw_tau,
            raw_prov,
        )

        return Uni7AgentTrustRecord(
            agent_id=returned_agent_id,
            active=active,
            revoked=revoked,
            trust_score=trust_score,
            last_updated_at=last_updated_at,
            evidence_digest=norm_digest,
            tau_label=norm_tau,
            provenance=norm_prov,
        )

    def read_task_escrow(self, agent_id: str, proposal_id: str) -> Uni7EscrowRecord:
        """Lê o estado de `task-ledger`/`escrow` na `uni-7` validando `node_info` e `code_id` pinado."""
        if not agent_id.strip() or not proposal_id.strip():
            raise Uni7QueryError("agent_id e proposal_id não podem ser vazios.")
        if self.config.task_ledger_escrow_code_id is None:
            raise Uni7ScopeError(
                "task_ledger_escrow_code_id deve estar pinado para consultar task-ledger/escrow em modo fail-closed."
            )

        data = self._query_smart(
            self.config.task_ledger_escrow_address,
            {"get_escrow_status": {"agent_id": agent_id, "proposal_id": proposal_id}},
            expected_code_id=self.config.task_ledger_escrow_code_id,
        )
        escrow_amount = _parse_non_negative_int(data.get("escrow_amount"), "escrow_amount")
        disputed = _parse_strict_bool(data, "disputed")
        slashed = _parse_strict_bool(data, "slashed")
        active = _parse_strict_bool(data, "active")
        returned_agent = data.get("agent_id")
        returned_proposal = data.get("proposal_id")
        if returned_agent != agent_id or returned_proposal != proposal_id:
            raise Uni7QueryError("Inconsistência de chaves no registro de task-ledger/escrow.")

        return Uni7EscrowRecord(
            agent_id=str(returned_agent),
            proposal_id=str(returned_proposal),
            escrow_amount=escrow_amount,
            disputed=disputed,
            slashed=slashed,
            active=active,
            code_id=self.config.task_ledger_escrow_code_id,
        )

    def query_task_ledger(self, task_id: str) -> Uni7TaskLedgerRecord:
        """Consulta estado de tarefa no contrato `task-ledger` em `uni-7` validando `node_info` e `code_id`."""
        if not self.config.task_ledger_address:
            raise Uni7QueryError("task_ledger_address não configurado no Uni7ClientConfig.")
        if self.config.task_ledger_code_id is None:
            raise Uni7ScopeError(
                "task_ledger_code_id deve estar pinado para consultar task-ledger em modo fail-closed."
            )
        if not isinstance(task_id, str) or not task_id.strip():
            raise Uni7QueryError("task_id deve ser uma string não vazia.")

        data = self._query_smart(
            self.config.task_ledger_address,
            {"get_task": {"task_id": task_id}},
            expected_code_id=self.config.task_ledger_code_id,
        )
        record = data.get("task") if isinstance(data.get("task"), Mapping) else data

        status = record.get("status")
        if not isinstance(status, str) or not status.strip():
            raise Uni7QueryError(
                f"Registro task-ledger sem status válido para task_id={task_id!r}."
            )
        active = _parse_strict_bool(record, "active")
        assignee = record.get("assignee")
        escrow_id = record.get("escrow_id")
        return Uni7TaskLedgerRecord(
            task_id=str(record.get("task_id", task_id)),
            status=status,
            assignee=str(assignee) if assignee is not None else None,
            escrow_id=str(escrow_id) if escrow_id is not None else None,
            active=active,
            code_id=self.config.task_ledger_code_id,
            chain_id=PINNED_JUNO_CHAIN_ID,
            raw=dict(record),
        )

    def query_escrow(self, escrow_id: str) -> Uni7EscrowDetailRecord:
        """Consulta estado de custódia no contrato `escrow` em `uni-7` validando `node_info` e `code_id`."""
        if not self.config.escrow_address:
            raise Uni7QueryError("escrow_address não configurado no Uni7ClientConfig.")
        if self.config.escrow_code_id is None:
            raise Uni7ScopeError(
                "escrow_code_id deve estar pinado para consultar escrow em modo fail-closed."
            )
        if not isinstance(escrow_id, str) or not escrow_id.strip():
            raise Uni7QueryError("escrow_id deve ser uma string não vazia.")

        data = self._query_smart(
            self.config.escrow_address,
            {"get_escrow": {"escrow_id": escrow_id}},
            expected_code_id=self.config.escrow_code_id,
        )
        record = data.get("escrow") if isinstance(data.get("escrow"), Mapping) else data

        status = record.get("status")
        if not isinstance(status, str) or not status.strip():
            raise Uni7QueryError(f"Registro escrow sem status válido para escrow_id={escrow_id!r}.")
        amount = _parse_non_negative_int(record.get("amount"), "amount")
        denom = record.get("denom")
        if not isinstance(denom, str) or not denom.strip():
            raise Uni7QueryError(f"Registro escrow sem denom válido para escrow_id={escrow_id!r}.")
        active = _parse_strict_bool(record, "active")
        payer = record.get("payer")
        payee = record.get("payee")
        return Uni7EscrowDetailRecord(
            escrow_id=str(record.get("escrow_id", escrow_id)),
            status=status,
            amount=amount,
            denom=denom,
            payer=str(payer) if payer is not None else None,
            payee=str(payee) if payee is not None else None,
            active=active,
            code_id=self.config.escrow_code_id,
            chain_id=PINNED_JUNO_CHAIN_ID,
            raw=dict(record),
        )

    def read_agent_telemetry(
        self,
        agent_id: str,
        proposal_id: str,
        *,
        lambda_per_day: int = 50_000,
        now_secs: int | None = None,
    ) -> Uni7AgentTelemetry:
        """Retorna telemetria consolidada de confiança (com decay) e escrow na Juno `uni-7`."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise Uni7QueryError("agent_id não pode ser vazio.")
        if not isinstance(proposal_id, str) or not proposal_id.strip():
            raise Uni7QueryError("agent_id e proposal_id não podem ser vazios.")
        if self.config.task_ledger_escrow_code_id is None:
            raise Uni7ScopeError(
                "task_ledger_escrow_code_id deve estar pinado para consultar task-ledger/escrow em modo fail-closed."
            )

        observed_at = int(time.time()) if now_secs is None else int(now_secs)
        with ThreadPoolExecutor(max_workers=2) as executor:
            agent_future = executor.submit(self.read_agent_trust, agent_id)
            escrow_future = executor.submit(self.read_task_escrow, agent_id, proposal_id)
            agent = agent_future.result()
            escrow = escrow_future.result()
        effective = agent.effective_trust(lambda_per_day=lambda_per_day, now_secs=observed_at)
        return Uni7AgentTelemetry(
            agent=agent,
            escrow=escrow,
            effective_trust_score=effective,
            lambda_per_day=lambda_per_day,
            observed_at=observed_at,
        )


# ---------------------------------------------------------------------------
# Adaptador EVM orientado por ABI (`ActionGate.json` e `Uni7BridgeReceiver.json`).
# ---------------------------------------------------------------------------


def _load_abi_payload(abi_path: str | Path) -> Mapping[str, Any]:
    path = Path(abi_path)
    if not path.is_file():
        raise Uni7QueryError(f"Arquivo ABI não encontrado: {path}")
    try:
        payload = strict_json_loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise Uni7QueryError(f"Falha ao ler ABI JSON '{path}': {exc}") from exc
    if not isinstance(payload, Mapping):
        raise Uni7QueryError(f"Conteúdo de '{path}' não é um objeto JSON.")
    return payload


def _validate_abi_envelope(
    payload: Mapping[str, Any], expected_contract: str
) -> tuple[str, str, list[Mapping[str, Any]]]:
    schema_version = str(payload.get("schema_version", ""))
    if schema_version != EXPECTED_ABI_SCHEMA_VERSION:
        raise Uni7QueryError(
            f"schema_version incompatível em {expected_contract}.json: "
            f"esperado '{EXPECTED_ABI_SCHEMA_VERSION}', obtido {schema_version!r}."
        )
    contract = str(payload.get("contract", ""))
    if contract != expected_contract:
        raise Uni7QueryError(
            f"Contrato ABI incompatível: esperado '{expected_contract}', obtido {contract!r}."
        )
    abi = payload.get("abi")
    if not isinstance(abi, list) or not abi:
        raise Uni7QueryError(f"Campo 'abi' ausente ou vazio em {expected_contract}.json.")
    expected_sha256 = payload.get("abi_sha256")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise Uni7QueryError(f"Campo 'abi_sha256' inválido em {expected_contract}.json.")
    computed_sha256 = hashlib.sha256(
        json.dumps(abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    if computed_sha256 != expected_sha256.lower():
        raise Uni7QueryError(
            f"Falha de integridade em {expected_contract}.json: "
            f"esperado {expected_sha256}, obtido {computed_sha256}."
        )
    return schema_version, computed_sha256, abi


@dataclass(frozen=True)
class Uni7PromotionPayload:
    """Payload canônico `Uni7BridgeReceiver.PromotionPayload` para promoção cross-chain `uni-7`."""

    source_contract_hash: str
    target_chain_id: int
    target_bridge_receiver: str
    bridge_nonce: int
    proposal_id: str
    model_name: str
    model_version: str
    new_model_address: str
    model_hash_before: str
    model_hash_after: str
    proof_hash: str
    mandate_expires_at: int
    daodao_mandate_active: bool
    agents_dao_mandate_active: bool
    pin_version: bool
    source_chain_id: str = UNI7_SOURCE_CHAIN_ID

    def __post_init__(self) -> None:
        norm_source = _normalize_bytes32(self.source_chain_id, "source_chain_id")
        if norm_source != UNI7_SOURCE_CHAIN_ID:
            raise Uni7ScopeError(
                f"source_chain_id divergente do piloto uni-7: esperado {UNI7_SOURCE_CHAIN_ID}, "
                f"obtido {norm_source}."
            )
        if _normalize_bytes32(self.source_contract_hash, "source_contract_hash") == _ZERO_BYTES32:
            raise Uni7QueryError("source_contract_hash não pode ser zero.")
        if _normalize_bytes32(self.proposal_id, "proposal_id") == _ZERO_BYTES32:
            raise Uni7QueryError("proposal_id não pode ser zero.")
        _normalize_bytes32(self.model_hash_before, "model_hash_before")
        if _normalize_bytes32(self.model_hash_after, "model_hash_after") == _ZERO_BYTES32:
            raise Uni7QueryError("model_hash_after não pode ser zero.")
        if _normalize_bytes32(self.proof_hash, "proof_hash") == _ZERO_BYTES32:
            raise Uni7QueryError("proof_hash não pode ser zero.")
        if (
            _normalize_evm_address(self.target_bridge_receiver, "target_bridge_receiver")
            == _ZERO_ADDRESS
        ):
            raise Uni7QueryError("target_bridge_receiver não pode ser address(0).")
        if _normalize_evm_address(self.new_model_address, "new_model_address") == _ZERO_ADDRESS:
            raise Uni7QueryError("new_model_address não pode ser address(0).")
        if not isinstance(self.model_name, str) or not self.model_name:
            raise Uni7QueryError("model_name não pode ser vazio.")
        if not isinstance(self.model_version, str) or not self.model_version:
            raise Uni7QueryError("model_version não pode ser vazio.")
        _abi_word_uint(self.target_chain_id, 256, "target_chain_id")
        _abi_word_uint(self.bridge_nonce, 64, "bridge_nonce")
        _abi_word_uint(self.mandate_expires_at, 64, "mandate_expires_at")
        _abi_word_bool(self.daodao_mandate_active, "daodao_mandate_active")
        _abi_word_bool(self.agents_dao_mandate_active, "agents_dao_mandate_active")
        _abi_word_bool(self.pin_version, "pin_version")

    def validate_mandate(self, now_secs: int) -> None:
        """Valida em modo fail-closed o mandato conjunto DAODAO + Agents DAO no instante `now_secs`."""
        if isinstance(now_secs, bool) or not isinstance(now_secs, int) or now_secs < 0:
            raise Uni7MandateError(
                f"now_secs inválido para validação de mandato: {now_secs!r}.",
                reason_code=REJECTED_NO_MANDATE,
            )
        if self.daodao_mandate_active is not True:
            raise Uni7MandateError(
                "Mandato DAODAO inativo (daodao_mandate_active=False).",
                reason_code=REJECTED_NO_MANDATE,
            )
        if self.agents_dao_mandate_active is not True:
            raise Uni7MandateError(
                "Mandato Agents DAO inativo (agents_dao_mandate_active=False).",
                reason_code=REJECTED_NO_MANDATE,
            )
        if self.mandate_expires_at <= now_secs:
            raise Uni7MandateError(
                f"Mandato expirado: mandate_expires_at={self.mandate_expires_at} <= now_secs={now_secs}.",
                reason_code=REJECTED_NO_MANDATE,
            )

    def compute_message_hash(self) -> str:
        """Calcula o digest canônico em paridade exata com `Uni7BridgeReceiver.computeMessageHash`."""
        encoded = b"".join(
            [
                _abi_word_bytes32(UNI7_BRIDGE_DOMAIN_TAG, "BRIDGE_DOMAIN_TAG"),
                _abi_word_bytes32(self.source_chain_id, "source_chain_id"),
                _abi_word_bytes32(self.source_contract_hash, "source_contract_hash"),
                _abi_word_uint(self.target_chain_id, 256, "target_chain_id"),
                _abi_word_address(self.target_bridge_receiver, "target_bridge_receiver"),
                _abi_word_uint(self.bridge_nonce, 64, "bridge_nonce"),
                _abi_word_bytes32(self.proposal_id, "proposal_id"),
                keccak256(self.model_name.encode("utf-8")),
                keccak256(self.model_version.encode("utf-8")),
                _abi_word_address(self.new_model_address, "new_model_address"),
                _abi_word_bytes32(self.model_hash_before, "model_hash_before"),
                _abi_word_bytes32(self.model_hash_after, "model_hash_after"),
                _abi_word_bytes32(self.proof_hash, "proof_hash"),
                _abi_word_uint(self.mandate_expires_at, 64, "mandate_expires_at"),
                _abi_word_bool(self.daodao_mandate_active, "daodao_mandate_active"),
                _abi_word_bool(self.agents_dao_mandate_active, "agents_dao_mandate_active"),
                _abi_word_bool(self.pin_version, "pin_version"),
            ]
        )
        return keccak256_hex(encoded)

    def abi_encode_tuple(self) -> bytes:
        """Codifica a tupla dinâmica `PromotionPayload` segundo a ABI Solidity."""
        name_tail = _abi_encode_dynamic_bytes(self.model_name.encode("utf-8"))
        version_tail = _abi_encode_dynamic_bytes(self.model_version.encode("utf-8"))
        head_size = 16 * 32
        name_offset = head_size
        version_offset = head_size + len(name_tail)

        head = b"".join(
            [
                _abi_word_bytes32(self.source_chain_id, "source_chain_id"),
                _abi_word_bytes32(self.source_contract_hash, "source_contract_hash"),
                _abi_word_uint(self.target_chain_id, 256, "target_chain_id"),
                _abi_word_address(self.target_bridge_receiver, "target_bridge_receiver"),
                _abi_word_uint(self.bridge_nonce, 64, "bridge_nonce"),
                _abi_word_bytes32(self.proposal_id, "proposal_id"),
                _abi_word_uint(name_offset, 256, "model_name_offset"),
                _abi_word_uint(version_offset, 256, "model_version_offset"),
                _abi_word_address(self.new_model_address, "new_model_address"),
                _abi_word_bytes32(self.model_hash_before, "model_hash_before"),
                _abi_word_bytes32(self.model_hash_after, "model_hash_after"),
                _abi_word_bytes32(self.proof_hash, "proof_hash"),
                _abi_word_uint(self.mandate_expires_at, 64, "mandate_expires_at"),
                _abi_word_bool(self.daodao_mandate_active, "daodao_mandate_active"),
                _abi_word_bool(self.agents_dao_mandate_active, "agents_dao_mandate_active"),
                _abi_word_bool(self.pin_version, "pin_version"),
            ]
        )
        return head + name_tail + version_tail


class ActionGateAbi:
    """Carregador e codificador ABI determinístico para `ActionGate.json` do `arkhe-chain`."""

    def __init__(self, payload: Mapping[str, Any]) -> None:
        schema_version, abi_sha256, abi = _validate_abi_envelope(payload, "ActionGate")
        self.schema_version = schema_version
        self.abi_sha256 = abi_sha256
        self.abi = abi

        self._find_function(
            "computeEffectiveTrust",
            expected_inputs=("uint256", "uint256", "uint256"),
            expected_outputs=("uint256",),
        )
        self._find_function(
            "getEffectiveTrust",
            expected_inputs=("bytes32",),
            expected_outputs=("uint256",),
        )
        self._find_function(
            "setAgentTrustAttestation",
            expected_inputs=("bytes32", "uint256", "uint64", "bytes32", "uint8"),
            expected_outputs=(),
        )
        self.compute_effective_trust_selector = (
            "0x" + keccak256(b"computeEffectiveTrust(uint256,uint256,uint256)")[:4].hex()
        )
        self.get_effective_trust_selector = (
            "0x" + keccak256(b"getEffectiveTrust(bytes32)")[:4].hex()
        )
        self.set_agent_trust_attestation_selector = (
            "0x"
            + keccak256(b"setAgentTrustAttestation(bytes32,uint256,uint64,bytes32,uint8)")[:4].hex()
        )

    @classmethod
    def from_file(cls, abi_path: str | Path) -> ActionGateAbi:
        return cls(_load_abi_payload(abi_path))

    def _find_function(
        self,
        name: str,
        *,
        expected_inputs: tuple[str, ...],
        expected_outputs: tuple[str, ...],
    ) -> Mapping[str, Any]:
        for entry in self.abi:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("type") != "function" or entry.get("name") != name:
                continue
            inputs = tuple(str(item.get("type", "")) for item in entry.get("inputs", []))
            outputs = tuple(str(item.get("type", "")) for item in entry.get("outputs", []))
            if inputs == expected_inputs and outputs == expected_outputs:
                return entry
        raise Uni7QueryError(
            f"Função ABI '{name}({','.join(expected_inputs)}) -> ({','.join(expected_outputs)})' "
            f"ausente em ActionGate.json."
        )

    def has_function(self, name: str) -> bool:
        return any(
            isinstance(entry, Mapping)
            and entry.get("type") == "function"
            and entry.get("name") == name
            for entry in self.abi
        )

    def encode_compute_effective_trust(
        self, trust_score: int, lambda_wad: int, elapsed_days: int
    ) -> str:
        """Codifica calldata para `ActionGate.computeEffectiveTrust(uint256,uint256,uint256)`."""
        args = b"".join(
            [
                _abi_word_uint(trust_score, 256, "trust_score"),
                _abi_word_uint(lambda_wad, 256, "lambda_wad"),
                _abi_word_uint(elapsed_days, 256, "elapsed_days"),
            ]
        )
        return self.compute_effective_trust_selector + args.hex()

    def encode_get_effective_trust(self, signer_key: str | bytes) -> str:
        """Codifica calldata para `ActionGate.getEffectiveTrust(bytes32)`."""
        return self.get_effective_trust_selector + _abi_word_bytes32(signer_key, "signer_key").hex()

    def encode_set_agent_trust_attestation(
        self,
        signer_key: str | bytes,
        trust_score: int,
        last_verified_at: int,
        evidence_digest: str | bytes,
        tau_label: int | str,
    ) -> str:
        """Codifica calldata para `ActionGate.setAgentTrustAttestation(bytes32,uint256,uint64,bytes32,uint8)`."""
        norm_digest = _normalize_bytes32(evidence_digest, "evidence_digest")
        if norm_digest == _ZERO_BYTES32:
            raise Uni7QueryError(
                "evidence_digest não pode ser zero ao codificar setAgentTrustAttestation."
            )
        if isinstance(tau_label, str):
            norm_tau = tau_label.strip()
            if norm_tau not in ACAL_TAU_LABEL_TO_CODE:
                raise Uni7QueryError(f"tau_label inválido para ActionGate: {tau_label!r}.")
            tau_code = ACAL_TAU_LABEL_TO_CODE[norm_tau]
        elif isinstance(tau_label, int) and not isinstance(tau_label, bool) and 0 <= tau_label <= 4:
            tau_code = tau_label
        else:
            raise Uni7QueryError(
                f"tau_label deve ser uint8 em [0, 4] ou rótulo τ válido: {tau_label!r}."
            )

        args = b"".join(
            [
                _abi_word_bytes32(signer_key, "signer_key"),
                _abi_word_uint(trust_score, 256, "trust_score"),
                _abi_word_uint(last_verified_at, 64, "last_verified_at"),
                _abi_word_bytes32(norm_digest, "evidence_digest"),
                _abi_word_uint(tau_code, 8, "tau_label"),
            ]
        )
        return self.set_agent_trust_attestation_selector + args.hex()

    def decode_uint256(self, raw_hex: str) -> int:
        """Decodifica retorno ABI `uint256` de 32 bytes em modo fail-closed."""
        if not isinstance(raw_hex, str):
            raise Uni7QueryError("Retorno de eth_call deve ser string hexadecimal.")
        cleaned = raw_hex.strip().lower().removeprefix("0x")
        if len(cleaned) != 64:
            raise Uni7QueryError(
                f"Retorno ABI uint256 inválido: esperado 32 bytes (64 hex), obtido {len(cleaned)}."
            )
        try:
            return int.from_bytes(bytes.fromhex(cleaned), "big")
        except ValueError as exc:
            raise Uni7QueryError(f"Retorno hexadecimal inválido para uint256: {exc}") from exc


class Uni7BridgeReceiverAbi:
    """Carregador e codificador ABI determinístico para `Uni7BridgeReceiver.json`."""

    def __init__(self, payload: Mapping[str, Any]) -> None:
        schema_version, abi_sha256, abi = _validate_abi_envelope(payload, "Uni7BridgeReceiver")
        self.schema_version = schema_version
        self.abi_sha256 = abi_sha256
        self.abi = abi

        self._verify_promotion_function(
            "computeMessageHash", extra_input_types=(), output_types=("bytes32",)
        )
        self._verify_promotion_function(
            "relayPromotion",
            extra_input_types=("bytes", "bytes", "bytes32"),
            output_types=("tuple",),
        )
        self.compute_message_hash_selector = (
            "0x"
            + keccak256(f"computeMessageHash({_PROMOTION_PAYLOAD_TUPLE_SIG})".encode())[:4].hex()
        )
        self.relay_promotion_selector = (
            "0x"
            + keccak256(
                f"relayPromotion({_PROMOTION_PAYLOAD_TUPLE_SIG},bytes,bytes,bytes32)".encode()
            )[:4].hex()
        )

    @classmethod
    def from_file(cls, abi_path: str | Path) -> Uni7BridgeReceiverAbi:
        return cls(_load_abi_payload(abi_path))

    def _verify_promotion_function(
        self,
        name: str,
        *,
        extra_input_types: tuple[str, ...],
        output_types: tuple[str, ...],
    ) -> Mapping[str, Any]:
        for entry in self.abi:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("type") != "function" or entry.get("name") != name:
                continue
            inputs = entry.get("inputs", [])
            outputs = entry.get("outputs", [])
            if not isinstance(inputs, list) or len(inputs) != 1 + len(extra_input_types):
                continue
            first = inputs[0]
            if not isinstance(first, Mapping) or first.get("type") != "tuple":
                continue
            components = tuple(
                str(c.get("type", ""))
                for c in first.get("components", [])
                if isinstance(c, Mapping)
            )
            rest_inputs = tuple(
                str(item.get("type", "")) for item in inputs[1:] if isinstance(item, Mapping)
            )
            out_types = tuple(
                str(item.get("type", "")) for item in outputs if isinstance(item, Mapping)
            )
            if (
                components == _PROMOTION_PAYLOAD_COMPONENT_TYPES
                and rest_inputs == extra_input_types
                and out_types == output_types
            ):
                return entry
        raise Uni7QueryError(
            f"Função ABI '{name}' com assinatura PromotionPayload ausente em Uni7BridgeReceiver.json."
        )

    def encode_compute_message_hash(self, payload: Uni7PromotionPayload) -> str:
        """Codifica calldata para `Uni7BridgeReceiver.computeMessageHash(PromotionPayload)`."""
        encoded_args = _abi_word_uint(32, 256, "payload_offset") + payload.abi_encode_tuple()
        return self.compute_message_hash_selector + encoded_args.hex()

    def encode_relay_promotion(
        self,
        payload: Uni7PromotionPayload,
        signature: bytes | bytearray | str,
        pubkey: bytes | bytearray | str,
        signature_scheme: str | bytes,
    ) -> str:
        """Codifica calldata para `Uni7BridgeReceiver.relayPromotion(PromotionPayload,bytes,bytes,bytes32)`."""
        sig_bytes = _normalize_raw_bytes(signature, "signature")
        pk_bytes = _normalize_raw_bytes(pubkey, "pubkey")
        scheme_word = _abi_word_bytes32(signature_scheme, "signature_scheme")

        payload_tail = payload.abi_encode_tuple()
        sig_tail = _abi_encode_dynamic_bytes(sig_bytes)
        pk_tail = _abi_encode_dynamic_bytes(pk_bytes)

        head_size = 4 * 32
        payload_offset = head_size
        sig_offset = payload_offset + len(payload_tail)
        pk_offset = sig_offset + len(sig_tail)

        head = b"".join(
            [
                _abi_word_uint(payload_offset, 256, "payload_offset"),
                _abi_word_uint(sig_offset, 256, "signature_offset"),
                _abi_word_uint(pk_offset, 256, "pubkey_offset"),
                scheme_word,
            ]
        )
        return self.relay_promotion_selector + (head + payload_tail + sig_tail + pk_tail).hex()

    def decode_relay_result(self, raw_hex: str) -> tuple[bool, str, str, str]:
        """Decodifica `RelayResult(bool promoted, bytes32 reasonCode, bytes32 modelId, bytes32 messageHash)`."""
        if not isinstance(raw_hex, str):
            raise Uni7QueryError("Retorno de relayPromotion deve ser string hexadecimal.")
        cleaned = raw_hex.strip().lower().removeprefix("0x")
        if len(cleaned) != 256:
            raise Uni7QueryError(
                f"Retorno ABI inválido para RelayResult: esperado 128 bytes (256 hex), obtido {len(cleaned)}."
            )
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise Uni7QueryError(f"Retorno hexadecimal inválido de RelayResult: {exc}") from exc
        promoted_word = int.from_bytes(raw[:32], "big")
        if promoted_word not in (0, 1):
            raise Uni7QueryError(f"Booleano inválido em RelayResult.promoted: {promoted_word}")
        return (
            promoted_word == 1,
            "0x" + raw[32:64].hex(),
            "0x" + raw[64:96].hex(),
            "0x" + raw[96:128].hex(),
        )


class Uni7EvmAdapter:
    """Adaptador EVM orientado por ABI (`ActionGate.json` e `Uni7BridgeReceiver.json`) para a ponte `uni-7`."""

    def __init__(
        self,
        *,
        action_gate_abi: ActionGateAbi | None = None,
        bridge_receiver_abi: Uni7BridgeReceiverAbi | None = None,
        evm_transport: EvmRpcTransport | None = None,
        evm_rpc_url: str | None = None,
        timeout_secs: float = 10.0,
    ) -> None:
        self.action_gate_abi = action_gate_abi
        self.bridge_receiver_abi = bridge_receiver_abi
        self.evm_rpc_url = evm_rpc_url
        self.timeout_secs = timeout_secs
        self._owns_evm_transport = evm_transport is None and bool(evm_rpc_url)
        if evm_transport is not None:
            self._evm_transport: EvmRpcTransport | None = evm_transport
        elif evm_rpc_url:
            self._evm_transport = HttpEvmRpcTransport(evm_rpc_url, timeout_secs=timeout_secs)
        else:
            self._evm_transport = None

    def close(self) -> None:
        """Fecha o transporte RPC EVM interno quando criado pelo adaptador."""
        if (
            self._owns_evm_transport
            and self._evm_transport is not None
            and hasattr(self._evm_transport, "close")
        ):
            self._evm_transport.close()

    def __enter__(self) -> Uni7EvmAdapter:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @classmethod
    def from_abi_paths(
        cls,
        *,
        action_gate_abi_path: str | Path | None = None,
        bridge_receiver_abi_path: str | Path | None = None,
        evm_transport: EvmRpcTransport | None = None,
        evm_rpc_url: str | None = None,
        timeout_secs: float = 10.0,
    ) -> Uni7EvmAdapter:
        ag_abi = ActionGateAbi.from_file(action_gate_abi_path) if action_gate_abi_path else None
        br_abi = (
            Uni7BridgeReceiverAbi.from_file(bridge_receiver_abi_path)
            if bridge_receiver_abi_path
            else None
        )
        return cls(
            action_gate_abi=ag_abi,
            bridge_receiver_abi=br_abi,
            evm_transport=evm_transport,
            evm_rpc_url=evm_rpc_url,
            timeout_secs=timeout_secs,
        )

    def encode_trust_attestation(
        self, signer_key: str | bytes, record: Uni7AgentTrustRecord
    ) -> str:
        """Codifica `ActionGate.setAgentTrustAttestation` a partir de um `Uni7AgentTrustRecord` verificado."""
        if self.action_gate_abi is None:
            raise Uni7QueryError("ActionGateAbi não configurado no Uni7EvmAdapter.")
        if (
            record.chain_id != PINNED_JUNO_CHAIN_ID
            or record.code_id != PINNED_AGENT_REGISTRY_CODE_ID
        ):
            raise Uni7ScopeError(
                f"Registro fora do escopo piloto uni-7/codeId 69: chain_id={record.chain_id!r}, code_id={record.code_id!r}."
            )
        if not record.active or record.revoked:
            raise Uni7QueryError(
                f"Agente '{record.agent_id}' inativo ou revogado na uni-7 não pode ser atestado no ActionGate."
            )
        norm_digest, _norm_tau, _norm_prov, tau_code = _validate_acal_evidence_and_tau(
            record.evidence_digest,
            record.tau_label,
            record.provenance,
        )
        return self.action_gate_abi.encode_set_agent_trust_attestation(
            signer_key,
            record.trust_score,
            record.last_updated_at,
            norm_digest,
            tau_code,
        )

    def verify_trust_decay_parity(
        self,
        action_gate_address: str,
        trust_score: int,
        lambda_per_day: int,
        elapsed_days: int,
        *,
        tolerance: int = 2,
    ) -> int:
        """Executa `eth_call` para `ActionGate.computeEffectiveTrust` e valida paridade com `compute_effective_trust_fp`."""
        if self.action_gate_abi is None:
            raise Uni7QueryError("ActionGateAbi não configurado no Uni7EvmAdapter.")
        if self._evm_transport is None:
            raise Uni7QueryError("evm_transport ou evm_rpc_url não configurado no Uni7EvmAdapter.")
        addr = _normalize_evm_address(action_gate_address, "action_gate_address")
        lambda_wad = lambda_per_day * 10**12
        calldata = self.action_gate_abi.encode_compute_effective_trust(
            trust_score, lambda_wad, elapsed_days
        )
        try:
            raw = self._evm_transport.eth_call(addr, calldata)
        except Uni7QueryError:
            raise
        except Exception as exc:
            raise Uni7QueryError(
                f"Falha fail-closed na chamada RPC computeEffectiveTrust em '{addr}': {exc}"
            ) from exc

        onchain_value = self.action_gate_abi.decode_uint256(str(raw))
        local_value = compute_effective_trust_fp(trust_score, lambda_per_day, elapsed_days)
        if abs(onchain_value - local_value) > tolerance:
            raise Uni7QueryError(
                f"Divergência de paridade de trust decay: on-chain={onchain_value}, "
                f"local={local_value}, tolerância={tolerance}."
            )
        return onchain_value

    def encode_promotion_message_hash(
        self,
        payload: Uni7PromotionPayload,
        *,
        now_secs: int | None = None,
    ) -> str:
        """Codifica calldata `Uni7BridgeReceiver.computeMessageHash(PromotionPayload)` após validar mandato."""
        if self.bridge_receiver_abi is None:
            raise Uni7QueryError("Uni7BridgeReceiverAbi não configurado no Uni7EvmAdapter.")
        current_ts = int(time.time()) if now_secs is None else now_secs
        payload.validate_mandate(current_ts)
        return self.bridge_receiver_abi.encode_compute_message_hash(payload)

    def encode_relay_promotion(
        self,
        payload: Uni7PromotionPayload,
        signature: bytes | bytearray | str,
        pubkey: bytes | bytearray | str,
        signature_scheme: str | bytes,
        *,
        now_secs: int | None = None,
    ) -> str:
        """Codifica calldata `Uni7BridgeReceiver.relayPromotion(PromotionPayload,bytes,bytes,bytes32)` após validar mandato."""
        if self.bridge_receiver_abi is None:
            raise Uni7QueryError("Uni7BridgeReceiverAbi não configurado no Uni7EvmAdapter.")
        current_ts = int(time.time()) if now_secs is None else now_secs
        payload.validate_mandate(current_ts)
        return self.bridge_receiver_abi.encode_relay_promotion(
            payload, signature, pubkey, signature_scheme
        )
