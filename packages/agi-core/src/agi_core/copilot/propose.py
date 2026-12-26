"""Cliente JSON-RPC do copiloto AGI-N1 para `AgiN1GateFacade` em Anvil.

Consome exclusivamente o ABI JSON determinístico publicado no padrão `agi-n1-abi-v1`
(sem duplicar contratos `.sol`), assina o digest da proposta em secp256k1 (low-s)
e bloqueia em modo fail-closed qualquer proposta rejeitada, `REJECTED_INDETERMINATE`
ou `SAFETY_VETO` antes de alcançar o atendente N1.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import tempfile
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from agi_core.langgraph_runner import LangGraphRunner

from agi_core.copilot.effect_ledger import (
    MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL,
    REASON_REJECTED_ALGORITHM_MISMATCH,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_NO_ADMISSION,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    AacaReconciliationRecord,
    AacaReconciliationStatus,
    ContainmentLevel,
    CopilotEffectLedgerPort,
    EffectLedgerError,
    EffectLedgerState,
    EffectReservationStatus,
    LedgerPurgeReceipt,
    ProposalEffectRecord,
    SeamS5BindingVerdict,
    SqliteProposalEffectLedger,
    derive_operation_id,
    max_containment_level,
    validate_aaca_algorithm_id,
    validate_aaca_digest_hex,
    validate_containment_level,
)
from agi_core.copilot.facade_adapter import (
    FacadeComplianceContext,
    decode_facade_decision,
    derive_proposal_idempotency_key,
    encode_facade_compute_signing_digest_calldata,
    encode_facade_evaluate_proposal_calldata,
    encode_facade_evaluate_with_compliance_calldata,
    facade_decision_to_onchain_receipt,
    translate_n1_proposal_to_facade,
    validate_human_decision_binding,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_REPLAY_NONCE,
    REASON_REJECTED_SAFETY_PLANE,
    REASON_REJECTED_SAFETY_VETO,
    REASON_REJECTED_UNAUTHORIZED_SIGNER,
    REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
    REASON_SAFETY_VETO,
    ZERO_ADDRESS,
    ZERO_BYTES32,
    ComplianceContext,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    ProposalOutcome,
    SafetyDecision,
    decode_reason_label,
    normalize_address,
    normalize_bytes32,
)
from agi_core.langgraph_contract import (
    ArkheGraphAdapter,
    ArkheGraphInput,
    ArkheGraphResult,
    LangGraphContractError,
    MediaModality,
    MultimodalAttachment,
    strict_json_loads,
)
from agi_core.receipt_kernel import (
    abi_encode_string,
    encode_bool,
    encode_bytes,
    encode_bytes32,
    encode_bytes32_array,
    encode_uint256,
    keccak256,
    keccak256_hex,
    read_abi_dynamic_bytes,
    read_abi_uint,
)
from agi_core.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeHandoffPort,
)

DEFAULT_ABI_DIR = Path(__file__).resolve().parent.parent / "abi"
DEFAULT_ABI_PATH = DEFAULT_ABI_DIR / "AgiN1GateFacade.json"
DEFAULT_MANIFEST_PATH = DEFAULT_ABI_DIR / "manifest.json"
DEFAULT_ABI_MANIFEST_PATH = DEFAULT_MANIFEST_PATH
COPILOT_LEDGER_TTL_ENV = "ARKHE_COPILOT_LEDGER_TTL_SECONDS"
EXPECTED_ABI_SCHEMA_VERSION = "agi-n1-abi-v1"

DEFAULT_MAX_P99_MS: float = 100.0
DEFAULT_RECEIPT_POLL_INTERVAL_MS: float = 2.0
OPERATIONAL_ENVELOPE_FALLBACK_STATE: str = "REJECTED_INDETERMINATE"


def compute_p99_ms(latencies_ms: Sequence[float]) -> float:
    """Calcula o percentil p99 (nearest-rank) em milissegundos de forma determinística."""
    if not latencies_ms:
        return 0.0
    ordered = sorted(float(value) for value in latencies_ms)
    rank = max(0, min(len(ordered) - 1, math.ceil(0.99 * len(ordered)) - 1))
    return ordered[rank]


class OperationalEnvelopeError(RuntimeError):
    """Erro interno fail-closed disparado ao violar o envelope operacional do copiloto N1."""

    def __init__(self, message: str, *, failure_reason: str, stage: str) -> None:
        super().__init__(message)
        self.failure_reason = failure_reason
        self.stage = stage


@dataclass(frozen=True)
class OperationalEnvelopeConfig:
    """Contrato imutável do envelope operacional AGI-N1 (`p99 <= 100 ms` e `REJECTED_INDETERMINATE`)."""

    max_p99_ms: float = DEFAULT_MAX_P99_MS
    receipt_poll_interval_ms: float = DEFAULT_RECEIPT_POLL_INTERVAL_MS
    fallback_decision_code: str = REASON_REJECTED_INDETERMINATE
    fallback_decision_label: str = OPERATIONAL_ENVELOPE_FALLBACK_STATE
    enforce_per_request_budget: bool = True
    window_size: int = 100

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_p99_ms, int | float)
            or isinstance(self.max_p99_ms, bool)
            or not math.isfinite(float(self.max_p99_ms))
            or float(self.max_p99_ms) <= 0.0
        ):
            raise ValueError(
                f"FAIL_CLOSED: max_p99_ms deve ser finito e positivo, obtido {self.max_p99_ms!r}"
            )
        if float(self.max_p99_ms) > DEFAULT_MAX_P99_MS:
            raise ValueError(
                f"FAIL_CLOSED: relaxamento post-hoc proibido: max_p99_ms ({self.max_p99_ms} ms) "
                f"excede o teto operacional canônico de {DEFAULT_MAX_P99_MS} ms"
            )
        if (
            not isinstance(self.receipt_poll_interval_ms, int | float)
            or isinstance(self.receipt_poll_interval_ms, bool)
            or not math.isfinite(float(self.receipt_poll_interval_ms))
            or float(self.receipt_poll_interval_ms) <= 0.0
        ):
            raise ValueError(
                "FAIL_CLOSED: receipt_poll_interval_ms deve ser finito e positivo, "
                f"obtido {self.receipt_poll_interval_ms!r}"
            )
        if self.fallback_decision_code != REASON_REJECTED_INDETERMINATE:
            raise ValueError(
                "FAIL_CLOSED: fallback_decision_code do envelope operacional deve ser "
                "REASON_REJECTED_INDETERMINATE"
            )
        if self.fallback_decision_label != OPERATIONAL_ENVELOPE_FALLBACK_STATE:
            raise ValueError(
                "FAIL_CLOSED: fallback_decision_label do envelope operacional deve ser "
                f"{OPERATIONAL_ENVELOPE_FALLBACK_STATE!r}"
            )
        if (
            not isinstance(self.window_size, int)
            or isinstance(self.window_size, bool)
            or self.window_size <= 0
        ):
            raise ValueError(
                f"FAIL_CLOSED: window_size deve ser inteiro positivo, obtido {self.window_size!r}"
            )

    @property
    def max_budget_secs(self) -> float:
        """Retorna o orçamento máximo de latência em segundos derivado de `max_p99_ms`."""
        return float(self.max_p99_ms) / 1000.0

    @property
    def receipt_poll_interval_secs(self) -> float:
        """Retorna o intervalo de sondagem de recibo em segundos."""
        return float(self.receipt_poll_interval_ms) / 1000.0


@dataclass(frozen=True)
class OperationalEnvelopeResult:
    """Resultado determinístico da avaliação do envelope operacional por proposta."""

    within_envelope: bool
    elapsed_ms: float
    max_p99_ms: float
    p99_ms: float
    sample_count: int
    decision_code: str
    decision_label: str
    failure_reason: str | None = None
    stage: str | None = None
    fallback_triggered: bool = False

    def __post_init__(self) -> None:
        if not self.within_envelope:
            if not self.fallback_triggered:
                raise ValueError(
                    "FAIL_CLOSED: resultado fora do envelope operacional exige fallback_triggered=True"
                )
            if self.decision_code != REASON_REJECTED_INDETERMINATE:
                raise ValueError(
                    "FAIL_CLOSED: resultado fora do envelope operacional exige "
                    "decision_code=REASON_REJECTED_INDETERMINATE"
                )
            if self.decision_label != OPERATIONAL_ENVELOPE_FALLBACK_STATE:
                raise ValueError(
                    "FAIL_CLOSED: resultado fora do envelope operacional exige "
                    f"decision_label={OPERATIONAL_ENVELOPE_FALLBACK_STATE!r}"
                )
            if not self.failure_reason or not self.failure_reason.strip():
                raise ValueError(
                    "FAIL_CLOSED: resultado fora do envelope operacional exige failure_reason explícito"
                )


@runtime_checkable
class ProposalVerifierPort(Protocol):
    """Porta fail-closed para verificação independente do recibo dentro do envelope operacional."""

    def verify_receipt(
        self,
        receipt: OnChainReceipt,
        *,
        timeout_secs: float | None = None,
    ) -> bool:
        """Valida o recibo on-chain dentro do orçamento restante; falhas acionam `REJECTED_INDETERMINATE`."""
        ...


@runtime_checkable
class OperationalEnvelopePort(Protocol):
    """Interface de aplicação e medição contínua do envelope operacional (`p99 <= 100 ms`)."""

    @property
    def config(self) -> OperationalEnvelopeConfig: ...

    @property
    def p99_ms(self) -> float: ...

    @property
    def last_result(self) -> OperationalEnvelopeResult | None: ...

    def remaining_budget_secs(
        self,
        started_at: float,
        *,
        stage: str,
        cap_secs: float | None = None,
    ) -> float: ...

    def record_outcome(
        self,
        elapsed_ms: float,
        *,
        stage: str,
        decision_code: str,
        decision_label: str,
        failure_reason: str | None = None,
    ) -> OperationalEnvelopeResult: ...


class OperationalEnvelopeEnforcer:
    """Executor fail-closed do envelope operacional AGI-N1 (`p99 <= 100 ms` e `REJECTED_INDETERMINATE`)."""

    def __init__(self, config: OperationalEnvelopeConfig | None = None) -> None:
        self._config = config if config is not None else OperationalEnvelopeConfig()
        self._samples_ms: deque[float] = deque(maxlen=self._config.window_size)
        self._last_result: OperationalEnvelopeResult | None = None

    @property
    def config(self) -> OperationalEnvelopeConfig:
        return self._config

    @property
    def samples_ms(self) -> tuple[float, ...]:
        return tuple(self._samples_ms)

    @property
    def p99_ms(self) -> float:
        return compute_p99_ms(tuple(self._samples_ms))

    @property
    def last_result(self) -> OperationalEnvelopeResult | None:
        return self._last_result

    def remaining_budget_secs(
        self,
        started_at: float,
        *,
        stage: str,
        cap_secs: float | None = None,
    ) -> float:
        """Retorna o orçamento de tempo restante em segundos ou dispara `OperationalEnvelopeError`."""
        elapsed_secs = max(0.0, time.monotonic() - started_at)
        remaining = self._config.max_budget_secs - elapsed_secs
        if remaining <= 0.0:
            raise OperationalEnvelopeError(
                f"FAIL_CLOSED: orçamento de latência ({self._config.max_p99_ms:.2f} ms) "
                f"excedido na etapa {stage!r} ({elapsed_secs * 1000.0:.2f} ms).",
                failure_reason="latency_budget_exceeded",
                stage=stage,
            )
        if cap_secs is not None:
            return min(remaining, float(cap_secs))
        return remaining

    def record_outcome(
        self,
        elapsed_ms: float,
        *,
        stage: str,
        decision_code: str,
        decision_label: str,
        failure_reason: str | None = None,
    ) -> OperationalEnvelopeResult:
        """Registra a latência observada e decide se a proposta permanece dentro do envelope."""
        measured_ms = max(0.0, float(elapsed_ms))
        self._samples_ms.append(measured_ms)
        current_p99 = self.p99_ms

        effective_failure = failure_reason
        if effective_failure is None:
            if self._config.enforce_per_request_budget and measured_ms > self._config.max_p99_ms:
                effective_failure = "latency_budget_exceeded"
            elif current_p99 > self._config.max_p99_ms:
                effective_failure = "p99_budget_exceeded"

        if effective_failure is not None:
            result = OperationalEnvelopeResult(
                within_envelope=False,
                elapsed_ms=measured_ms,
                max_p99_ms=self._config.max_p99_ms,
                p99_ms=current_p99,
                sample_count=len(self._samples_ms),
                decision_code=self._config.fallback_decision_code,
                decision_label=self._config.fallback_decision_label,
                failure_reason=effective_failure,
                stage=stage,
                fallback_triggered=True,
            )
        else:
            result = OperationalEnvelopeResult(
                within_envelope=True,
                elapsed_ms=measured_ms,
                max_p99_ms=self._config.max_p99_ms,
                p99_ms=current_p99,
                sample_count=len(self._samples_ms),
                decision_code=decision_code,
                decision_label=decision_label,
                failure_reason=None,
                stage=stage,
                fallback_triggered=False,
            )
        self._last_result = result
        return result


@runtime_checkable
class CopilotRpcPort(Protocol):
    """Porta mínima fail-closed para injeção de transporte JSON-RPC do copiloto N1."""

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
    ) -> Any:
        """Executa chamada JSON-RPC 2.0 do copiloto com token delegado HMAC-SHA256 e timeout fail-closed."""
        ...


# Parâmetros da curva secp256k1 (Ethereum ECDSA).
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N = _SECP256K1_N >> 1
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    p_mod = _SECP256K1_P
    y1_sq = (y1 * y1) % p_mod
    s = (4 * x1 * y1_sq) % p_mod
    m = (3 * x1 * x1) % p_mod
    x3 = (m * m - 2 * s) % p_mod
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p_mod
    z3 = (2 * y1 * z1) % p_mod
    return (x3, y3, z3)


def _jacobian_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p_mod = _SECP256K1_P
    z1_sq = (z1 * z1) % p_mod
    z2_sq = (z2 * z2) % p_mod
    u1 = (x1 * z2_sq) % p_mod
    u2 = (x2 * z1_sq) % p_mod
    s1 = (y1 * z2 * z2_sq) % p_mod
    s2 = (y2 * z1 * z1_sq) % p_mod
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p1)
    h = (u2 - u1) % p_mod
    r = (s2 - s1) % p_mod
    h_sq = (h * h) % p_mod
    h_cu = (h * h_sq) % p_mod
    u1_h_sq = (u1 * h_sq) % p_mod
    x3 = (r * r - h_cu - 2 * u1_h_sq) % p_mod
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % p_mod
    z3 = (h * z1 * z2) % p_mod
    return (x3, y3, z3)


def _point_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    scalar = k % _SECP256K1_N
    if scalar == 0:
        return None
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while scalar > 0:
        if scalar & 1:
            result = _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        scalar >>= 1
    rx, ry, rz = result
    if rz == 0:
        return None
    z_inv = pow(rz, -1, _SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % _SECP256K1_P
    return ((rx * z_inv2) % _SECP256K1_P, (ry * z_inv2 * z_inv) % _SECP256K1_P)


def private_key_to_address(private_key_hex: str) -> str:
    """Deriva o endereço Ethereum de 20 bytes a partir da chave privada secp256k1."""
    cleaned = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv_int = int(cleaned, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Chave privada secp256k1 fora do intervalo válido")
    pub = _point_mul(priv_int, _SECP256K1_G)
    if pub is None:
        raise ValueError("Falha ao derivar ponto público secp256k1")
    pub_bytes = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return "0x" + keccak256(pub_bytes)[-20:].hex()


def _rfc6979_nonce(private_key_int: int, digest_bytes: bytes) -> int:
    """Gera nonce determinístico RFC 6979 (HMAC-SHA256) para assinatura ECDSA secp256k1."""
    x_bytes = private_key_int.to_bytes(32, "big")
    h1 = digest_bytes
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x_bytes + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_bytes + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _SECP256K1_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest_secp256k1(private_key_hex: str, digest_hex: str) -> bytes:
    """Assina um digest de 32 bytes em secp256k1 (low-s) retornando 65 bytes (`r || s || v`)."""
    cleaned_pk = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv_int = int(cleaned_pk, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Chave privada secp256k1 inválida")
    digest_bytes = bytes.fromhex(normalize_bytes32(digest_hex, "digest")[2:])
    z = int.from_bytes(digest_bytes, "big")
    k = _rfc6979_nonce(priv_int, digest_bytes)
    point = _point_mul(k, _SECP256K1_G)
    if point is None:
        raise RuntimeError("Ponto efêmero inválido na assinatura ECDSA")
    rx, ry = point
    r = rx % _SECP256K1_N
    if r == 0:
        raise RuntimeError("Componente r nulo na assinatura ECDSA")
    s = (pow(k, -1, _SECP256K1_N) * (z + r * priv_int)) % _SECP256K1_N
    if s == 0:
        raise RuntimeError("Componente s nulo na assinatura ECDSA")
    rec_id = (ry & 1) | (2 if rx >= _SECP256K1_N else 0)
    if s > _SECP256K1_HALF_N:
        s = _SECP256K1_N - s
        rec_id ^= 1
    v = 27 + (rec_id & 1)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def _canonical_abi_type(param: dict[str, Any]) -> str:
    param_type = str(param["type"])
    if param_type.startswith("tuple"):
        suffix = param_type[len("tuple") :]
        inner = ",".join(_canonical_abi_type(comp) for comp in param["components"])
        return f"({inner}){suffix}"
    return param_type


def _abi_entry_signature(entry: dict[str, Any]) -> str:
    inputs = ",".join(_canonical_abi_type(item) for item in entry.get("inputs", []))
    return f"{entry['name']}({inputs})"


def load_action_gate_abi(
    abi_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Carrega e valida a integridade SHA-256 (`abi_sha256` e `file_sha256`) da ABI canônica."""
    target = Path(abi_path) if abi_path is not None else DEFAULT_ABI_PATH
    resolved_manifest = (
        Path(manifest_path) if manifest_path is not None else target.parent / "manifest.json"
    )
    if not target.is_file():
        raise FileNotFoundError(f"Arquivo ABI ausente: {target}")
    if not resolved_manifest.is_file():
        raise FileNotFoundError(f"Manifesto ABI ausente: {resolved_manifest}")

    from agi_core.artifact_guard import assert_not_pickle

    raw_bytes = target.read_bytes()
    assert_not_pickle(raw_bytes, source_name=str(target))
    actual_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    raw = strict_json_loads(raw_bytes)
    if raw.get("schema_version") != EXPECTED_ABI_SCHEMA_VERSION:
        raise ValueError(f"schema_version inesperado na ABI: {raw.get('schema_version')!r}")

    contract_name = str(raw.get("contract") or "AgiN1GateFacade")
    abi = raw.get("abi")
    if not isinstance(abi, list) or not abi:
        raise ValueError(f"Campo 'abi' ausente ou inválido em {target.name}")
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
        "utf-8"
    )
    actual_abi_sha256 = hashlib.sha256(canonical).hexdigest()
    expected_abi_sha256 = raw.get("abi_sha256")
    if actual_abi_sha256 != expected_abi_sha256:
        raise ValueError(
            f"Deriva de integridade na ABI {target.name}: esperado {expected_abi_sha256}, obtido {actual_abi_sha256}"
        )

    manifest_bytes = resolved_manifest.read_bytes()
    assert_not_pickle(manifest_bytes, source_name=str(resolved_manifest))
    manifest = strict_json_loads(manifest_bytes)
    if manifest.get("schema_version") != EXPECTED_ABI_SCHEMA_VERSION:
        raise ValueError(
            f"schema_version inesperado em manifest.json: {manifest.get('schema_version')!r}"
        )
    manifest_contracts = manifest.get("contracts")
    if not isinstance(manifest_contracts, dict) or contract_name not in manifest_contracts:
        raise ValueError(f"Contrato {contract_name!r} ausente em manifest.json")
    manifest_entry = manifest_contracts[contract_name]
    if manifest_entry.get("file") != target.name:
        raise ValueError(
            f"Arquivo ABI divergente do manifesto: esperado {manifest_entry.get('file')!r}, obtido {target.name!r}"
        )
    if manifest_entry.get("abi_sha256") != actual_abi_sha256:
        raise ValueError(
            f"Deriva de abi_sha256 em manifest.json para {contract_name}: "
            f"esperado {manifest_entry.get('abi_sha256')}, obtido {actual_abi_sha256}"
        )
    if manifest_entry.get("file_sha256") != actual_file_sha256:
        raise ValueError(
            f"Deriva de file_sha256 em manifest.json para {contract_name}: "
            f"esperado {manifest_entry.get('file_sha256')}, obtido {actual_file_sha256}"
        )

    functions: dict[str, bytes] = {}
    events: dict[str, str] = {}
    for entry in abi:
        entry_type = entry.get("type")
        if entry_type == "function":
            sig = _abi_entry_signature(entry)
            functions[entry["name"]] = keccak256(sig.encode("utf-8"))[:4]
        elif entry_type == "event":
            sig = _abi_entry_signature(entry)
            events[entry["name"]] = keccak256_hex(sig.encode("utf-8"))

    required_functions: tuple[str, ...] = (
        "computeSigningDigest",
        "evaluateProposalWithCompliance",
    )
    required_events: tuple[str, ...] = ("AgiN1ReceiptSealed",)

    for required_fn in required_functions:
        if required_fn not in functions:
            raise ValueError(f"Função obrigatória ausente na ABI: {required_fn}")
    for required_ev in required_events:
        if required_ev not in events:
            raise ValueError(f"Evento obrigatório ausente na ABI: {required_ev}")

    return {
        "contract": contract_name,
        "schema_version": raw["schema_version"],
        "solc_version": manifest.get("solc_version", raw.get("solc_version")),
        "evm_version": manifest.get("evm_version", raw.get("evm_version")),
        "abi_sha256": actual_abi_sha256,
        "file_sha256": actual_file_sha256,
        "abi": abi,
        "selectors": functions,
        "event_topics": events,
    }


def encode_tuple(fields: list[tuple[bool, bytes]]) -> bytes:
    """Codifica uma tupla Solidity ABI onde cada item é `(is_dynamic, encoded_bytes)`."""
    head_size = 32 * len(fields)
    head_parts: list[bytes] = []
    tail_parts: list[bytes] = []
    tail_offset = head_size
    for is_dynamic, encoded in fields:
        if is_dynamic:
            head_parts.append(encode_uint256(tail_offset))
            tail_parts.append(encoded)
            tail_offset += len(encoded)
        else:
            if len(encoded) != 32:
                raise ValueError(f"Campo estático ABI deve ter 32 bytes, obtido {len(encoded)}")
            head_parts.append(encoded)
    return b"".join(head_parts) + b"".join(tail_parts)


def compute_signer_key(signature_scheme: str, pubkey: str) -> str:
    """Calcula `keccak256(abi.encode(signatureScheme, pubkey))` alinhado a `AgiN1GateFacade`."""
    pubkey_bytes = bytes.fromhex(normalize_address(pubkey, "pubkey")[2:])
    return keccak256_hex(
        encode_tuple(
            [
                (False, encode_bytes32(signature_scheme)),
                (True, encode_bytes(pubkey_bytes)),
            ]
        )
    )


def build_default_compliance_context(proposal: N1Proposal) -> ComplianceContext:
    """Deriva o `ComplianceContext` M6 determinístico para uma `N1Proposal`."""
    pii_commitment = keccak256_hex(
        encode_tuple(
            [
                (True, abi_encode_string("AGI_N1_SANITIZED_PII_COMMITMENT")),
                (False, encode_bytes32(proposal.context_hash)),
                (False, encode_bool(proposal.pii_exposed)),
                (False, encode_bytes32(proposal.consent_scope)),
            ]
        )
    )
    regulatory_trail_hash = keccak256_hex(
        encode_tuple(
            [
                (
                    True,
                    abi_encode_string(
                        "LGPD_13709_2018::DECRETO_13135_2026::HUMAN_OVERSIGHT_REQUIRED"
                    ),
                ),
                (False, encode_bytes32(proposal.proposal_hash)),
                (False, encode_bytes32(proposal.context_hash)),
                (False, encode_bytes32(proposal.consent_scope)),
            ]
        )
    )
    return ComplianceContext(
        consent_scope=proposal.consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pii_exposed=proposal.pii_exposed,
        pii_sanitized=not proposal.pii_exposed,
        decree13135_human_oversight=True,
        lgpd_anonymization_opinion=False,
    )


def encode_proposal_tuple(proposal: N1Proposal, *, nonce: int | None = None) -> bytes:
    """Codifica a struct `Proposal` conforme `AgiN1GateFacade.sol` (14 campos)."""
    pubkey_bytes = bytes.fromhex(proposal.pubkey[2:])
    effective_nonce = proposal.nonce if nonce is None else int(nonce)
    return encode_tuple(
        [
            (False, encode_bytes32(proposal.proposal_hash)),
            (False, encode_bytes32(proposal.model_id)),
            (True, abi_encode_string(proposal.model_name)),
            (True, abi_encode_string(proposal.model_version)),
            (False, encode_bytes32(proposal.context_hash)),
            (True, encode_bytes(proposal.payload)),
            (False, encode_bytes32(proposal.action_type_hash)),
            (False, encode_uint256(proposal.risk_score)),
            (False, encode_bool(proposal.is_write_action)),
            (True, encode_bytes32_array(proposal.evidence_refs)),
            (False, encode_uint256(proposal.evidence_coverage)),
            (True, encode_bytes(pubkey_bytes)),
            (False, encode_bytes32(proposal.signature_scheme)),
            (False, encode_uint256(effective_nonce)),
        ]
    )


def encode_compliance_context_fields(compliance: ComplianceContext) -> list[tuple[bool, bytes]]:
    """Retorna os 7 campos estáticos de `AgiN1GateFacade.ComplianceContext` para codificação inline."""
    return [
        (False, encode_bytes32(compliance.consent_scope)),
        (False, encode_bytes32(compliance.pii_commitment)),
        (False, encode_bytes32(compliance.regulatory_trail_hash)),
        (False, encode_bool(compliance.pii_exposed)),
        (False, encode_bool(compliance.pii_sanitized)),
        (False, encode_bool(compliance.decree13135_human_oversight)),
        (False, encode_bool(compliance.lgpd_anonymization_opinion)),
    ]


class AbiArityMismatchError(ValueError):
    """Erro disparado quando a aridade codificada diverge da ABI JSON carregada."""


def validate_abi_function_arity(
    abi_bundle: dict[str, Any],
    function_name: str,
    encoded_arg_count: int,
) -> None:
    """Valida que a função existe na ABI carregada e possui exatamente `encoded_arg_count` entradas."""
    abi_entries = abi_bundle.get("abi")
    if not isinstance(abi_entries, list):
        raise AbiArityMismatchError(
            f"ABI carregada inválida ao validar {function_name}: campo 'abi' ausente"
        )
    matching = [
        entry
        for entry in abi_entries
        if isinstance(entry, dict)
        and entry.get("type") == "function"
        and entry.get("name") == function_name
    ]
    if not matching:
        raise AbiArityMismatchError(f"Função {function_name!r} ausente na ABI carregada")
    declared_arities = [len(entry.get("inputs", [])) for entry in matching]
    if encoded_arg_count not in declared_arities:
        raise AbiArityMismatchError(
            f"Divergência de aridade ABI em {function_name}: "
            f"ABI declara {declared_arities} argumento(s), encoder forneceu {encoded_arg_count}"
        )


def encode_compute_signing_digest_calldata(
    proposal: N1Proposal,
    compliance: ComplianceContext,
    selector: bytes,
    *,
    nonce: int | None = None,
    abi_bundle: dict[str, Any] | None = None,
) -> str:
    """Codifica calldata de `computeSigningDigest(Proposal,ComplianceContext)`."""
    if abi_bundle is not None:
        validate_abi_function_arity(abi_bundle, "computeSigningDigest", 2)
    body = encode_tuple(
        [
            (True, encode_proposal_tuple(proposal, nonce=nonce)),
            *encode_compliance_context_fields(compliance),
        ]
    )
    return "0x" + (selector + body).hex()


def encode_evaluate_proposal_calldata(
    proposal: N1Proposal,
    signature: bytes,
    selector: bytes,
    *,
    nonce: int | None = None,
    abi_bundle: dict[str, Any] | None = None,
) -> str:
    """Codifica calldata de `evaluateProposal(Proposal,bytes)`."""
    if abi_bundle is not None:
        validate_abi_function_arity(abi_bundle, "evaluateProposal", 2)
    body = encode_tuple(
        [
            (True, encode_proposal_tuple(proposal, nonce=nonce)),
            (True, encode_bytes(signature)),
        ]
    )
    return "0x" + (selector + body).hex()


def encode_evaluate_proposal_with_compliance_calldata(
    proposal: N1Proposal,
    compliance: ComplianceContext,
    signature: bytes,
    selector: bytes,
    *,
    nonce: int | None = None,
    abi_bundle: dict[str, Any] | None = None,
) -> str:
    """Codifica calldata de `evaluateProposalWithCompliance(Proposal,ComplianceContext,bytes)`."""
    if abi_bundle is not None:
        validate_abi_function_arity(abi_bundle, "evaluateProposalWithCompliance", 3)
    body = encode_tuple(
        [
            (True, encode_proposal_tuple(proposal, nonce=nonce)),
            *encode_compliance_context_fields(compliance),
            (True, encode_bytes(signature)),
        ]
    )
    return "0x" + (selector + body).hex()


def encode_last_nonce_calldata(
    signer_key: str,
    selector: bytes,
    *,
    abi_bundle: dict[str, Any] | None = None,
) -> str:
    """Codifica calldata de `lastNonce(bytes32)`."""
    if abi_bundle is not None:
        validate_abi_function_arity(abi_bundle, "lastNonce", 1)
    return "0x" + (selector + encode_bytes32(signer_key)).hex()


def _is_loopback_http_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url.strip())
    return parsed.scheme in {"http", "https"} and parsed.hostname in {
        "127.0.0.1",
        "localhost",
        "::1",
    }


def _resolve_copilot_delegation_key(
    rpc_url: str,
    *,
    delegation_key: bytes | str | None = None,
    private_key: str | None = None,
) -> bytes | str:
    if delegation_key is not None:
        return delegation_key
    env_key = os.environ.get("ARKHE_RUNTIME_DELEGATION_KEY", "").strip()
    if env_key:
        return env_key
    if _is_loopback_http_url(rpc_url):
        if private_key:
            return hashlib.sha256(
                b"arkhe-runtime-copilot-local-v1:" + private_key.encode("utf-8")
            ).digest()
        return os.urandom(32)
    raise RuntimeClientError(
        "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY ou delegation_key obrigatório para RPC não-loopback."
    )


def _resolve_default_runtime_client(
    rpc_url: str,
    *,
    delegation_key: bytes | str | None = None,
    private_key: str | None = None,
    actor: str = "quadratic-agi-n1",
    timeout_secs: float = DEFAULT_MAX_P99_MS / 1000.0,
) -> HttpRuntimeClient:
    """Resolve `HttpRuntimeClient` canônico de `agi_core.runtime_client` limitado pelo envelope operacional."""
    effective_key = _resolve_copilot_delegation_key(
        rpc_url,
        delegation_key=delegation_key,
        private_key=private_key,
    )
    return HttpRuntimeClient(
        base_url=rpc_url,
        delegation_key=effective_key,
        actor=actor,
        timeout_secs=timeout_secs,
    )


def _json_rpc(
    rpc_url: str,
    method: str,
    params: list[Any],
    timeout_secs: float = DEFAULT_MAX_P99_MS / 1000.0,
    *,
    runtime_client: RuntimeHandoffPort | CopilotRpcPort | None = None,
    delegation_key: bytes | str | None = None,
    actor: str = "quadratic-agi-n1",
) -> Any:
    client: RuntimeHandoffPort | CopilotRpcPort = (
        runtime_client
        if runtime_client is not None
        else _resolve_default_runtime_client(
            rpc_url,
            delegation_key=delegation_key,
            actor=actor,
            timeout_secs=timeout_secs,
        )
    )
    return client.submit_copilot_rpc(
        method,
        params,
        actor=actor,
        timeout_secs=timeout_secs,
    )


class ActionGateCopilotClient:
    """Cliente do copiloto N1 para submissão de propostas ao `AgiN1GateFacade` via porta `RuntimeHandoffPort`."""

    def __init__(
        self,
        *,
        rpc_url: str,
        gate_address: str,
        private_key: str,
        abi_path: str | Path | None = None,
        sender_address: str | None = None,
        timeout_secs: float | None = None,
        operational_envelope: OperationalEnvelopeConfig | None = None,
        verifier: ProposalVerifierPort | Callable[[OnChainReceipt], bool] | None = None,
        runtime_client: RuntimeHandoffPort | CopilotRpcPort | None = None,
        delegation_key: bytes | str | None = None,
        runtime_actor: str = "quadratic-agi-n1",
        effect_ledger: CopilotEffectLedgerPort | None = None,
        effect_ledger_path: str | Path | None = None,
        ledger_retention_seconds: int | None = None,
        graph_runner: LangGraphRunner | ArkheGraphAdapter | None = None,
        require_aaca_admission: bool = False,
        default_containment_level: ContainmentLevel | None = None,
        default_aaca_receipt_ref: AacaCompetenceReceiptRef | None = None,
    ) -> None:
        if graph_runner is not None and not isinstance(graph_runner, ArkheGraphAdapter):
            raise TypeError(
                "FAIL_CLOSED: graph_runner deve implementar o protocolo ArkheGraphAdapter."
            )
        if default_containment_level is not None:
            default_containment_level = validate_containment_level(
                default_containment_level,
                field_name="default_containment_level",
            )
        if default_aaca_receipt_ref is not None and not isinstance(
            default_aaca_receipt_ref, AacaCompetenceReceiptRef
        ):
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: default_aaca_receipt_ref deve ser instância de AacaCompetenceReceiptRef.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        self._require_aaca_admission: bool = bool(require_aaca_admission)
        self._default_containment_level: ContainmentLevel | None = default_containment_level
        self._default_aaca_receipt_ref: AacaCompetenceReceiptRef | None = default_aaca_receipt_ref
        self._last_aaca_s5_verdict: SeamS5BindingVerdict | None = None
        self._last_aaca_reconciliation: AacaReconciliationRecord | None = None
        self._graph_runner: LangGraphRunner | ArkheGraphAdapter | None = graph_runner
        self._operational_envelope: OperationalEnvelopeConfig = (
            operational_envelope
            if operational_envelope is not None
            else OperationalEnvelopeConfig()
        )
        self._envelope_enforcer: OperationalEnvelopeEnforcer = OperationalEnvelopeEnforcer(
            self._operational_envelope
        )
        self._verifier: ProposalVerifierPort | Callable[[OnChainReceipt], bool] | None = verifier
        self.rpc_url = rpc_url
        self.gate_address = normalize_address(gate_address, "gate_address")
        self.private_key = private_key
        self.signer_address = private_key_to_address(private_key)
        self.sender_address = (
            normalize_address(sender_address, "sender_address")
            if sender_address
            else self.signer_address
        )
        if timeout_secs is not None:
            requested_timeout = float(timeout_secs)
            if not math.isfinite(requested_timeout) or requested_timeout <= 0.0:
                raise ValueError(
                    f"FAIL_CLOSED: timeout_secs deve ser finito e positivo, obtido {timeout_secs!r}"
                )
            self.timeout_secs = min(requested_timeout, self._operational_envelope.max_budget_secs)
        else:
            self.timeout_secs = self._operational_envelope.max_budget_secs
        self.runtime_actor = runtime_actor
        self._delegation_key = delegation_key
        self._runtime_client: RuntimeHandoffPort | CopilotRpcPort = (
            runtime_client
            if runtime_client is not None
            else _resolve_default_runtime_client(
                rpc_url,
                delegation_key=delegation_key,
                private_key=private_key,
                actor=runtime_actor,
                timeout_secs=self.timeout_secs,
            )
        )
        self.abi_bundle = load_action_gate_abi(abi_path)
        self._is_facade = self.abi_bundle["contract"] == "AgiN1GateFacade"
        self._compute_digest_selector: bytes = self.abi_bundle["selectors"]["computeSigningDigest"]
        self._compute_digest_takes_compliance: bool = any(
            entry.get("type") == "function"
            and entry.get("name") == "computeSigningDigest"
            and len(entry.get("inputs", [])) >= 2
            for entry in self.abi_bundle["abi"]
        )
        self._policy_metadata_cache: tuple[str, str] | None = None
        self._evaluate_with_compliance_selector: bytes = self.abi_bundle["selectors"][
            "evaluateProposalWithCompliance"
        ]
        self._evaluate_proposal_selector: bytes | None = self.abi_bundle["selectors"].get(
            "evaluateProposal"
        )
        self._evaluate_selector: bytes | None = self._evaluate_proposal_selector
        self._last_nonce_selector: bytes | None = self.abi_bundle["selectors"].get("lastNonce")
        self._policy_id_selector: bytes | None = self.abi_bundle["selectors"].get("policyId")
        self._policy_version_selector: bytes | None = self.abi_bundle["selectors"].get(
            "policyVersion"
        )
        self._receipt_sealed_topic0: str = self.abi_bundle["event_topics"]["AgiN1ReceiptSealed"]
        self._ledger_retention_seconds: int | None = self._resolve_ledger_retention_seconds(
            ledger_retention_seconds
        )
        self._last_ledger_purge_receipt: LedgerPurgeReceipt | None = None
        self._effect_ledger: CopilotEffectLedgerPort = self._resolve_effect_ledger(
            effect_ledger=effect_ledger,
            effect_ledger_path=effect_ledger_path,
        )
        if self._ledger_retention_seconds is not None:
            self._last_ledger_purge_receipt = self._effect_ledger.purge_expired_terminal(
                max_age_seconds=self._ledger_retention_seconds
            )

    @staticmethod
    def _validate_positive_retention_seconds(value: int, *, source: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"FAIL_CLOSED: {source} deve ser um inteiro > 0, obtido {value!r}")
        return value

    @classmethod
    def _resolve_ledger_retention_seconds(
        cls,
        ledger_retention_seconds: int | None,
    ) -> int | None:
        if ledger_retention_seconds is not None:
            return cls._validate_positive_retention_seconds(
                ledger_retention_seconds,
                source="ledger_retention_seconds",
            )
        raw_env = os.environ.get(COPILOT_LEDGER_TTL_ENV)
        if raw_env is None or raw_env == "":
            return None
        stripped = raw_env.strip()
        if not stripped:
            raise ValueError(
                f"FAIL_CLOSED: {COPILOT_LEDGER_TTL_ENV} deve ser um inteiro > 0, obtido {raw_env!r}"
            )
        try:
            parsed = int(stripped, 10)
        except ValueError as exc:
            raise ValueError(
                f"FAIL_CLOSED: {COPILOT_LEDGER_TTL_ENV} deve ser um inteiro > 0, obtido {raw_env!r}"
            ) from exc
        return cls._validate_positive_retention_seconds(
            parsed,
            source=COPILOT_LEDGER_TTL_ENV,
        )

    @staticmethod
    def _resolve_effect_ledger(
        *,
        effect_ledger: CopilotEffectLedgerPort | None,
        effect_ledger_path: str | Path | None,
    ) -> CopilotEffectLedgerPort:
        if effect_ledger is not None:
            return effect_ledger
        if effect_ledger_path is not None:
            return SqliteProposalEffectLedger(effect_ledger_path)
        env_path = os.environ.get("ARKHE_COPILOT_EFFECT_LEDGER_PATH", "").strip()
        if env_path:
            return SqliteProposalEffectLedger(env_path)
        default_dir = Path(tempfile.gettempdir()) / "arkhe-copilot-effect-ledger"
        return SqliteProposalEffectLedger(
            default_dir / f"ledger-{os.getpid()}-{uuid.uuid4().hex}.sqlite3"
        )

    @property
    def effect_ledger(self) -> CopilotEffectLedgerPort:
        """Retorna o Effect Ledger persistido vinculado ao cliente do copiloto."""
        return self._effect_ledger

    @property
    def ledger_retention_seconds(self) -> int | None:
        """Retorna o TTL de retenção do Effect Ledger em segundos, se configurado."""
        return self._ledger_retention_seconds

    @property
    def last_ledger_purge_receipt(self) -> LedgerPurgeReceipt | None:
        """Retorna o último `LedgerPurgeReceipt` emitido pelo cliente, se houver."""
        return self._last_ledger_purge_receipt

    def purge_expired_ledger_records(
        self,
        *,
        max_age_seconds: int | None = None,
        now_epoch: float | None = None,
    ) -> LedgerPurgeReceipt | None:
        """Expurga registros terminais expirados no Effect Ledger conforme TTL configurado."""
        effective_ttl = (
            self._validate_positive_retention_seconds(max_age_seconds, source="max_age_seconds")
            if max_age_seconds is not None
            else self._ledger_retention_seconds
        )
        if effective_ttl is None:
            return None
        receipt = self._effect_ledger.purge_expired_terminal(
            max_age_seconds=effective_ttl,
            now_epoch=now_epoch,
        )
        self._last_ledger_purge_receipt = receipt
        return receipt

    @property
    def graph_runner(self) -> LangGraphRunner | ArkheGraphAdapter | None:
        """Retorna o executor de grafo (`ArkheGraphAdapter` / `LangGraphRunner`) acoplado ao copiloto."""
        return self._graph_runner

    @property
    def operational_envelope(self) -> OperationalEnvelopeConfig:
        """Retorna o contrato de envelope operacional (`p99 <= 100 ms`) vinculado ao cliente."""
        return self._operational_envelope

    @property
    def last_envelope_result(self) -> OperationalEnvelopeResult | None:
        """Retorna o último `OperationalEnvelopeResult` registrado pelo cliente."""
        return self._envelope_enforcer.last_result

    @property
    def operational_envelope_p99_ms(self) -> float:
        """Retorna o percentil `p99` em milissegundos observado na janela do envelope operacional."""
        return self._envelope_enforcer.p99_ms

    @property
    def operational_envelope_samples_ms(self) -> tuple[float, ...]:
        """Retorna as amostras de latência em milissegundos registradas no envelope operacional."""
        return self._envelope_enforcer.samples_ms

    @property
    def last_aaca_s5_verdict(self) -> SeamS5BindingVerdict | None:
        """Retorna o último veredito fail-closed do Seam S5 (`D -> E`), se avaliado."""
        return self._last_aaca_s5_verdict

    @property
    def last_aaca_reconciliation(self) -> AacaReconciliationRecord | None:
        """Retorna o último `AacaReconciliationRecord` emitido no Seam S6 (`E -> B`), se houver."""
        return self._last_aaca_reconciliation

    def _should_enforce_seam_s5(
        self,
        *,
        aaca_receipt_ref: AacaCompetenceReceiptRef | None,
        containment_level: ContainmentLevel | None,
        algorithm_id: str | None,
        require_aaca_admission: bool | None,
    ) -> bool:
        explicit_require = (
            self._require_aaca_admission
            if require_aaca_admission is None
            else bool(require_aaca_admission)
        )
        return (
            explicit_require
            or aaca_receipt_ref is not None
            or containment_level is not None
            or algorithm_id is not None
            or self._default_containment_level is not None
            or self._default_aaca_receipt_ref is not None
        )

    def evaluate_seam_s5_admission(
        self,
        *,
        aaca_receipt_ref: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        algorithm_id: str | None = None,
    ) -> SeamS5BindingVerdict:
        """Valida em modo fail-closed o Seam S5 (`D -> E`, semântica fechada F0.1) antes do despacho ao `AgiN1GateFacade`.

        Contratos fail-closed obrigatórios:
        - Exige `aaca_receipt_ref` válido (`AacaCompetenceReceiptRef`) e `algorithm_id` não nulo;
          caso contrário retorna `admitted=False` com `reason_code=REJECTED_NO_ADMISSION`.
        - Exige correspondência exata de `algorithm_id` (`REJECTED_ALGORITHM_MISMATCH`) e
          cobertura do piso epistêmico para o nível efetivo (`REJECTED_INSUFFICIENT_EPISTEMIC_STATE`).
        - Exige `signed_finality_receipt_digest` válido (64 hexadecimais minúsculos não-zero)
          sempre que o nível efetivo de contenção estiver em `("L3", "L4", "L5")` ou
          `derived_epistemic_state` estiver em `(BOUNDED_VERIFIED, FORMALLY_VERIFIED)`; caso
          contrário retorna `admitted=False` com `reason_code=REJECTED_NO_ADMISSION`.
        """
        effective_ref = (
            aaca_receipt_ref if aaca_receipt_ref is not None else self._default_aaca_receipt_ref
        )
        requested_level: ContainmentLevel = (
            validate_containment_level(containment_level, field_name="containment_level")
            if containment_level is not None
            else (
                self._default_containment_level
                if self._default_containment_level is not None
                else (
                    effective_ref.containment_level
                    if isinstance(effective_ref, AacaCompetenceReceiptRef)
                    else "L1"
                )
            )
        )
        req_algo = (
            validate_aaca_algorithm_id(algorithm_id, field_name="algorithm_id")
            if algorithm_id is not None
            else None
        )
        min_for_req = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[requested_level]

        if not isinstance(effective_ref, AacaCompetenceReceiptRef):
            verdict = SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_NO_ADMISSION,
                effective_containment_level=requested_level,
                minimum_required_epistemic_state=min_for_req,
                derived_epistemic_state=None,
            )
            self._last_aaca_s5_verdict = verdict
            return verdict

        effective_level = max_containment_level(requested_level, effective_ref.containment_level)
        min_required = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[effective_level]
        effective_state = AacaEpistemicState.parse(effective_ref.derived_epistemic_state)
        ref_digest = effective_ref.receipt_ref_digest()

        if req_algo is None:
            verdict = SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_NO_ADMISSION,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=effective_state,
                algorithm_id=effective_ref.algorithm_id,
                gate_id=effective_ref.gate_id,
                algorithm_card_digest=effective_ref.algorithm_card_digest,
                gate_verdicts_digest=effective_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )
            self._last_aaca_s5_verdict = verdict
            return verdict

        if effective_ref.algorithm_id != req_algo:
            verdict = SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_ALGORITHM_MISMATCH,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=effective_state,
                algorithm_id=effective_ref.algorithm_id,
                gate_id=effective_ref.gate_id,
                algorithm_card_digest=effective_ref.algorithm_card_digest,
                gate_verdicts_digest=effective_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )
            self._last_aaca_s5_verdict = verdict
            return verdict

        if not effective_ref.satisfies_containment_level(effective_level):
            verdict = SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=effective_state,
                algorithm_id=effective_ref.algorithm_id,
                gate_id=effective_ref.gate_id,
                algorithm_card_digest=effective_ref.algorithm_card_digest,
                gate_verdicts_digest=effective_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )
            self._last_aaca_s5_verdict = verdict
            return verdict

        requires_finality_digest = effective_level in ("L3", "L4", "L5") or effective_state in (
            AacaEpistemicState.BOUNDED_VERIFIED,
            AacaEpistemicState.FORMALLY_VERIFIED,
        )
        if requires_finality_digest:
            finality_valid = False
            if effective_ref.signed_finality_receipt_digest is not None:
                try:
                    validate_aaca_digest_hex(
                        effective_ref.signed_finality_receipt_digest,
                        field_name="signed_finality_receipt_digest",
                    )
                    finality_valid = True
                except AacaOperationalSeamError:
                    finality_valid = False
            if not finality_valid:
                verdict = SeamS5BindingVerdict(
                    admitted=False,
                    reason_code=REASON_REJECTED_NO_ADMISSION,
                    effective_containment_level=effective_level,
                    minimum_required_epistemic_state=min_required,
                    derived_epistemic_state=effective_state,
                    algorithm_id=effective_ref.algorithm_id,
                    gate_id=effective_ref.gate_id,
                    algorithm_card_digest=effective_ref.algorithm_card_digest,
                    gate_verdicts_digest=effective_ref.gate_verdicts_digest,
                    receipt_ref_digest=ref_digest,
                )
                self._last_aaca_s5_verdict = verdict
                return verdict

        verdict = SeamS5BindingVerdict(
            admitted=True,
            reason_code="ADMITTED_AACA_SEAM_S5",
            effective_containment_level=effective_level,
            minimum_required_epistemic_state=min_required,
            derived_epistemic_state=effective_state,
            algorithm_id=effective_ref.algorithm_id,
            gate_id=effective_ref.gate_id,
            algorithm_card_digest=effective_ref.algorithm_card_digest,
            gate_verdicts_digest=effective_ref.gate_verdicts_digest,
            receipt_ref_digest=ref_digest,
        )
        self._last_aaca_s5_verdict = verdict
        return verdict

    def _fail_closed_aaca_receipt(
        self,
        proposal: N1Proposal,
        *,
        reason_label: str,
        chain_id: int = 0,
    ) -> OnChainReceipt:
        reason_code = keccak256_hex(reason_label.encode("utf-8"))
        return OnChainReceipt(
            approved=False,
            decision_code=reason_code,
            decision_label=reason_label,
            receipt_hash=ZERO_BYTES32,
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            policy_id=ZERO_BYTES32,
            policy_version="",
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_plane_decision=SafetyDecision(
                approved=False,
                reason_code=reason_code,
                veto_hash=ZERO_BYTES32,
                signature="0x",
                safety_signer=ZERO_ADDRESS,
            ),
            chain_id=chain_id,
            gate_address=self.gate_address,
            tx_hash=ZERO_BYTES32,
            block_number=0,
            log_index=0,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            signing_digest=ZERO_BYTES32,
            signature="0x",
            consent_scope=proposal.consent_scope,
            pii_commitment=ZERO_BYTES32,
            regulatory_trail_hash=ZERO_BYTES32,
            pinned_model_id=ZERO_BYTES32,
            proposal_hash=proposal.proposal_hash,
            model_id=proposal.model_id,
            signature_valid=False,
        )

    def reconcile_aaca_post_dispatch(
        self,
        *,
        idempotency_key: str,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        effect_failed: bool = False,
        algorithm_card_invalidated: bool = False,
        failure_detail: str | None = None,
    ) -> ProposalEffectRecord:
        """Executa reconciliação pós-despacho do Seam S6 (`E -> B`) no Effect Ledger."""
        updated = self._effect_ledger.record_aaca_reconciliation(
            idempotency_key=idempotency_key,
            observed_algorithm_card_digest=observed_algorithm_card_digest,
            observed_gate_verdicts_digest=observed_gate_verdicts_digest,
            effect_failed=effect_failed,
            algorithm_card_invalidated=algorithm_card_invalidated,
            failure_detail=failure_detail,
        )
        self._last_aaca_reconciliation = updated.aaca_reconciliation
        return updated

    def _run_graph_turn(
        self,
        proposal: N1Proposal,
        *,
        thread_id: str | None,
        step_input: str | None,
        attachments: Sequence[MultimodalAttachment],
        resume_from_checkpoint: bool,
    ) -> ArkheGraphResult | None:
        """Executa ou retoma um turno no `ArkheGraphAdapter` com validação estritamente fail-closed."""
        if thread_id is None:
            if attachments:
                raise LangGraphContractError(
                    "FAIL_CLOSED: thread_id é obrigatório ao fornecer anexos multimodais."
                )
            if resume_from_checkpoint:
                raise LangGraphContractError(
                    "FAIL_CLOSED: thread_id é obrigatório quando resume_from_checkpoint=True."
                )
            return None
        if self._graph_runner is None:
            raise LangGraphContractError(
                "FAIL_CLOSED: graph_runner é obrigatório quando thread_id é informado."
            )
        resolved_input = (
            step_input.strip()
            if isinstance(step_input, str) and step_input.strip()
            else f"{proposal.action_type}:{proposal.proposal_id}"
        )
        if resume_from_checkpoint:
            graph_result = self._graph_runner.resume(
                thread_id,
                step_input=resolved_input,
                attachments=tuple(attachments),
            )
        else:
            context_hex = (
                proposal.context_hash[2:]
                if proposal.context_hash.startswith("0x")
                else proposal.context_hash
            )
            graph_result = self._graph_runner.invoke(
                ArkheGraphInput(
                    thread_id=thread_id,
                    step_input=resolved_input,
                    context_hash=context_hex,
                    attachments=tuple(attachments),
                )
            )
        self._verify_image_grounding_in_result(attachments, graph_result)
        return graph_result

    @staticmethod
    def _verify_image_grounding_in_result(
        attachments: Sequence[MultimodalAttachment],
        graph_result: ArkheGraphResult,
    ) -> None:
        """Exige `grounded_regions` não vazias e ancoradas ao `image_sha256` para anexos de imagem."""
        image_attachments = [item for item in attachments if item.modality == MediaModality.IMAGE]
        if not image_attachments:
            return
        raw_regions = graph_result.output_payload.get("grounded_regions")
        if (
            isinstance(raw_regions, (str, bytes))
            or not isinstance(raw_regions, Sequence)
            or not raw_regions
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: grounded_regions ausente ou vazio no resultado do grafo para anexo de imagem."
            )
        anchored_hashes: set[str] = set()
        for idx, region in enumerate(raw_regions):
            if not isinstance(region, dict):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: grounded_regions[{idx}] inválido no resultado do copiloto."
                )
            region_sha = region.get("image_sha256")
            region_text = region.get("text")
            region_bbox = region.get("bbox")
            if (
                not isinstance(region_sha, str)
                or len(region_sha) != 64
                or not isinstance(region_text, str)
                or not region_text.strip()
                or not isinstance(region_bbox, (list, tuple))
                or len(region_bbox) != 4
            ):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: grounded_regions[{idx}] sem ancoragem completa (bbox/text/image_sha256)."
                )
            anchored_hashes.add(region_sha.lower())
        for img in image_attachments:
            if not any(hmac.compare_digest(sha, img.content_sha256) for sha in anchored_hashes):
                raise LangGraphContractError(
                    "FAIL_CLOSED: anexo de imagem sem região OCR ancorada ao image_sha256 "
                    f"{img.content_sha256}."
                )

    @staticmethod
    def _bind_graph_digests_to_proposal(
        proposal: N1Proposal,
        graph_result: ArkheGraphResult,
    ) -> N1Proposal:
        """Vincula os digests do checkpoint e anexos multimodais às `evidence_refs` da proposta."""
        extra_refs = [
            normalize_bytes32(graph_result.state_digest_sha256, "graph_state_digest_sha256"),
            *(
                normalize_bytes32(digest, "graph_attachment_digest")
                for digest in graph_result.attachment_digests
            ),
        ]
        merged_refs = tuple(dict.fromkeys((*proposal.evidence_refs, *extra_refs)))
        if merged_refs == proposal.evidence_refs:
            return proposal
        return replace(proposal, evidence_refs=merged_refs)

    def reconcile_proposal_effect(
        self,
        *,
        idempotency_key: str,
        resolution: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
    ) -> ProposalEffectRecord:
        """Reconcilia explicitamente um efeito em `RECONCILIATION_REQUIRED` para `Commit` ou `Compensate`."""
        existing = self._effect_ledger.get(idempotency_key)
        effective_receipt = (
            receipt if receipt is not None else (existing.receipt if existing else None)
        )
        if resolution == EffectLedgerState.COMMIT and human_decision is not None:
            if effective_receipt is None:
                raise ValueError(
                    "FAIL_CLOSED: reconciliação para Commit com HumanDecision exige OnChainReceipt"
                )
            validate_human_decision_binding(effective_receipt, human_decision)
        return self._effect_ledger.reconcile(
            idempotency_key=idempotency_key,
            resolution=resolution,
            reason=reason,
            receipt=receipt,
            human_decision=human_decision,
            forwarded_to_attendant=forwarded_to_attendant,
        )

    def _get_runtime_client(self) -> RuntimeHandoffPort | CopilotRpcPort:
        return self._runtime_client

    def _invoke_rpc_within_envelope(
        self,
        method: str,
        params: list[Any],
        *,
        started_at: float,
        stage: str,
    ) -> Any:
        """Executa chamada JSON-RPC estritamente dentro do orçamento de latência do envelope operacional."""
        call_timeout = self._envelope_enforcer.remaining_budget_secs(
            started_at,
            stage=stage,
            cap_secs=self.timeout_secs,
        )
        try:
            result = self._get_runtime_client().submit_copilot_rpc(
                method,
                params,
                actor=self.runtime_actor,
                timeout_secs=call_timeout,
            )
        except OperationalEnvelopeError:
            raise
        except AbiArityMismatchError:
            raise
        except TimeoutError as exc:
            raise OperationalEnvelopeError(
                f"FAIL_CLOSED: timeout RPC em {stage!r}: {exc}",
                failure_reason="latency_budget_exceeded",
                stage=stage,
            ) from exc
        except Exception as exc:
            raise OperationalEnvelopeError(
                f"FAIL_CLOSED: RPC indisponível em {stage!r}: {type(exc).__name__}: {exc}",
                failure_reason="rpc_unavailable",
                stage=stage,
            ) from exc
        self._envelope_enforcer.remaining_budget_secs(started_at, stage=stage)
        return result

    def _verify_receipt_within_envelope(
        self,
        receipt: OnChainReceipt,
        *,
        started_at: float,
    ) -> None:
        """Executa o verificador opcional de recibo dentro do orçamento restante do envelope operacional."""
        if self._verifier is None:
            return
        remaining_secs = self._envelope_enforcer.remaining_budget_secs(
            started_at,
            stage="verifier_check",
            cap_secs=self.timeout_secs,
        )
        try:
            if isinstance(self._verifier, ProposalVerifierPort):
                verified = bool(self._verifier.verify_receipt(receipt, timeout_secs=remaining_secs))
            else:
                verified = bool(self._verifier(receipt))
        except OperationalEnvelopeError:
            raise
        except TimeoutError as exc:
            raise OperationalEnvelopeError(
                f"FAIL_CLOSED: verificador excedeu o orçamento de latência: {exc}",
                failure_reason="latency_budget_exceeded",
                stage="verifier_check",
            ) from exc
        except Exception as exc:
            raise OperationalEnvelopeError(
                f"FAIL_CLOSED: verificador indisponível: {type(exc).__name__}: {exc}",
                failure_reason="verifier_unavailable",
                stage="verifier_check",
            ) from exc
        self._envelope_enforcer.remaining_budget_secs(started_at, stage="verifier_check")
        if not verified:
            raise OperationalEnvelopeError(
                "FAIL_CLOSED: verificador rejeitou ou não confirmou o recibo on-chain.",
                failure_reason="verifier_unavailable",
                stage="verifier_check",
            )

    def _read_policy_metadata(self, *, started_at: float) -> tuple[str, str]:
        if self._policy_metadata_cache is not None:
            return self._policy_metadata_cache
        policy_id = ZERO_BYTES32
        policy_version = "0.1.0"
        if self._policy_id_selector is not None:
            raw_pid = self._invoke_rpc_within_envelope(
                "eth_call",
                [
                    {"to": self.gate_address, "data": "0x" + self._policy_id_selector.hex()},
                    "latest",
                ],
                started_at=started_at,
                stage="policy_id",
            )
            if isinstance(raw_pid, str) and len(raw_pid) >= 66:
                policy_id = normalize_bytes32(raw_pid[:66], "policy_id")
        if self._policy_version_selector is not None:
            raw_pver = self._invoke_rpc_within_envelope(
                "eth_call",
                [
                    {"to": self.gate_address, "data": "0x" + self._policy_version_selector.hex()},
                    "latest",
                ],
                started_at=started_at,
                stage="policy_version",
            )
            if isinstance(raw_pver, str) and len(raw_pver) >= 130:
                cleaned = raw_pver[2:] if raw_pver.startswith("0x") else raw_pver
                buf = bytes.fromhex(cleaned)
                str_offset = read_abi_uint(buf, 0)
                decoded_ver = read_abi_dynamic_bytes(buf, str_offset).decode("utf-8")
                if decoded_ver:
                    policy_version = decoded_ver
        self._policy_metadata_cache = (policy_id, policy_version)
        return self._policy_metadata_cache

    def _fail_closed_indeterminate_receipt(
        self,
        proposal: N1Proposal,
        *,
        chain_id: int,
        signing_digest: str = ZERO_BYTES32,
        signature_hex: str = "0x",
    ) -> OnChainReceipt:
        return OnChainReceipt(
            approved=False,
            decision_code=REASON_REJECTED_INDETERMINATE,
            decision_label="REJECTED_INDETERMINATE",
            receipt_hash=ZERO_BYTES32,
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            policy_id=ZERO_BYTES32,
            policy_version="",
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_plane_decision=SafetyDecision(
                approved=False,
                reason_code=REASON_REJECTED_INDETERMINATE,
                veto_hash=ZERO_BYTES32,
                signature="0x",
                safety_signer=ZERO_ADDRESS,
            ),
            chain_id=chain_id,
            gate_address=self.gate_address,
            tx_hash=ZERO_BYTES32,
            block_number=0,
            log_index=0,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            signing_digest=signing_digest,
            signature=signature_hex,
            consent_scope=proposal.consent_scope,
            pii_commitment=ZERO_BYTES32,
            regulatory_trail_hash=ZERO_BYTES32,
            pinned_model_id=ZERO_BYTES32,
            proposal_hash=proposal.proposal_hash,
            model_id=proposal.model_id,
            signature_valid=False,
        )

    def _resolve_next_nonce(self, proposal: N1Proposal, *, started_at: float) -> int:
        if proposal.nonce > 0:
            return int(proposal.nonce)
        if self._last_nonce_selector is None:
            return 1
        signer_key = compute_signer_key(proposal.signature_scheme, proposal.pubkey)
        calldata = encode_last_nonce_calldata(
            signer_key, self._last_nonce_selector, abi_bundle=self.abi_bundle
        )
        raw = self._invoke_rpc_within_envelope(
            "eth_call",
            [{"to": self.gate_address, "data": calldata}, "latest"],
            started_at=started_at,
            stage="resolve_nonce",
        )
        current_nonce = int(str(raw), 16) if isinstance(raw, str) and raw != "0x" else 0
        return current_nonce + 1

    def submit_proposal(
        self,
        proposal: N1Proposal,
        *,
        override_signature: bytes | None = None,
        enforce_compliance: bool | None = None,
        compliance: ComplianceContext | None = None,
        use_compliance_endpoint: bool = True,
        aaca_receipt_ref: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        algorithm_id: str | None = None,
        require_aaca_admission: bool | None = None,
    ) -> OnChainReceipt:
        """Assina e submete uma `N1Proposal` ao `AgiN1GateFacade` sob o envelope operacional fail-closed."""
        if self._should_enforce_seam_s5(
            aaca_receipt_ref=aaca_receipt_ref,
            containment_level=containment_level,
            algorithm_id=algorithm_id,
            require_aaca_admission=require_aaca_admission,
        ):
            verdict = self.evaluate_seam_s5_admission(
                aaca_receipt_ref=aaca_receipt_ref,
                containment_level=containment_level,
                algorithm_id=algorithm_id,
            )
            if not verdict.admitted:
                return self._fail_closed_aaca_receipt(
                    proposal,
                    reason_label=verdict.reason_code,
                )

        # Valida aridade contra a ABI carregada antes de qualquer chamada RPC (`eth_call`).
        validate_abi_function_arity(self.abi_bundle, "computeSigningDigest", 2)
        should_use_compliance = (
            enforce_compliance
            if enforce_compliance is not None
            else (use_compliance_endpoint or compliance is not None)
        )
        if should_use_compliance or self._evaluate_proposal_selector is None:
            validate_abi_function_arity(self.abi_bundle, "evaluateProposalWithCompliance", 3)
        else:
            validate_abi_function_arity(self.abi_bundle, "evaluateProposal", 2)
        if proposal.nonce <= 0 and self._last_nonce_selector is not None:
            validate_abi_function_arity(self.abi_bundle, "lastNonce", 1)

        started_at = time.monotonic()
        chain_id = 0
        signing_digest = ZERO_BYTES32
        signature_hex = "0x"
        try:
            chain_id_hex = self._invoke_rpc_within_envelope(
                "eth_chainId",
                [],
                started_at=started_at,
                stage="eth_chainId",
            )
            chain_id = int(chain_id_hex, 16) if isinstance(chain_id_hex, str) else int(chain_id_hex)

            effective_nonce = self._resolve_next_nonce(proposal, started_at=started_at)
            policy_id, policy_version = self._read_policy_metadata(started_at=started_at)
            facade_proposal, default_compliance = translate_n1_proposal_to_facade(
                proposal,
                nonce=effective_nonce,
                policy_id=policy_id,
                policy_version=policy_version,
                emit_warning=True,
            )
            effective_compliance = (
                FacadeComplianceContext(
                    consent_scope=compliance.consent_scope,
                    pii_commitment=compliance.pii_commitment,
                    regulatory_trail_hash=compliance.regulatory_trail_hash,
                    pii_exposed=compliance.pii_exposed,
                    pii_sanitized=compliance.pii_sanitized,
                    decree13135_human_oversight=compliance.decree13135_human_oversight,
                    lgpd_anonymization_opinion=compliance.lgpd_anonymization_opinion,
                )
                if compliance is not None
                else default_compliance
            )
            digest_calldata = encode_facade_compute_signing_digest_calldata(
                facade_proposal,
                self._compute_digest_selector,
                compliance=effective_compliance,
            )
            digest_hex = self._invoke_rpc_within_envelope(
                "eth_call",
                [{"to": self.gate_address, "data": digest_calldata}, "latest"],
                started_at=started_at,
                stage="compute_signing_digest",
            )
            signing_digest = normalize_bytes32(str(digest_hex), "signing_digest")
            signature = (
                override_signature
                if override_signature is not None
                else sign_digest_secp256k1(self.private_key, signing_digest)
            )
            signature_hex = "0x" + signature.hex()

            if should_use_compliance or self._evaluate_proposal_selector is None:
                eval_calldata = encode_facade_evaluate_with_compliance_calldata(
                    facade_proposal,
                    effective_compliance,
                    signature,
                    self._evaluate_with_compliance_selector,
                )
            else:
                eval_calldata = encode_facade_evaluate_proposal_calldata(
                    facade_proposal,
                    signature,
                    self._evaluate_proposal_selector,
                )

            call_raw = self._invoke_rpc_within_envelope(
                "eth_call",
                [
                    {"from": self.sender_address, "to": self.gate_address, "data": eval_calldata},
                    "latest",
                ],
                started_at=started_at,
                stage="evaluate_proposal",
            )
            decoded = decode_facade_decision(str(call_raw))

            tx_hash = self._invoke_rpc_within_envelope(
                "eth_sendTransaction",
                [
                    {
                        "from": self.sender_address,
                        "to": self.gate_address,
                        "data": eval_calldata,
                        "gas": "0x2dc6c0",
                    }
                ],
                started_at=started_at,
                stage="send_transaction",
            )
            tx_receipt = None
            poll_interval_secs = self._operational_envelope.receipt_poll_interval_secs
            while True:
                remaining_poll = self._envelope_enforcer.remaining_budget_secs(
                    started_at,
                    stage="receipt_poll",
                    cap_secs=self.timeout_secs,
                )
                tx_receipt = self._invoke_rpc_within_envelope(
                    "eth_getTransactionReceipt",
                    [tx_hash],
                    started_at=started_at,
                    stage="receipt_poll",
                )
                if tx_receipt is not None:
                    break
                sleep_secs = min(poll_interval_secs, max(0.0, remaining_poll))
                if sleep_secs > 0.0:
                    time.sleep(sleep_secs)

            if not isinstance(tx_receipt, dict) or tx_receipt.get("status") != "0x1":
                raise OperationalEnvelopeError(
                    "FAIL_CLOSED: recibo on-chain ausente ou com status diferente de 0x1.",
                    failure_reason="receipt_unsealed",
                    stage="receipt_poll",
                )

            block_number = int(str(tx_receipt.get("blockNumber", "0x0")), 16)
            log_index = 0
            found_sealed_log = False
            for log in tx_receipt.get("logs", []):
                topics = [str(t).lower() for t in (log.get("topics") or [])]
                if not topics or topics[0] != self._receipt_sealed_topic0:
                    continue
                if str(log.get("address", "")).lower() != self.gate_address:
                    continue
                if len(topics) >= 4 and topics[1] == decoded["receipt_hash"]:
                    log_index = int(str(log.get("logIndex", "0x0")), 16)
                    found_sealed_log = True
                    break

            if not found_sealed_log:
                raise OperationalEnvelopeError(
                    "FAIL_CLOSED: evento AgiN1ReceiptSealed ausente no recibo on-chain.",
                    failure_reason="receipt_unsealed",
                    stage="receipt_poll",
                )

            if self._is_facade:
                receipt = facade_decision_to_onchain_receipt(
                    decoded,
                    proposal=proposal,
                    chain_id=chain_id,
                    gate_address=self.gate_address,
                    tx_hash=str(tx_hash),
                    block_number=block_number,
                    log_index=log_index,
                    signing_digest=signing_digest,
                    signature_hex=signature_hex,
                )
            else:
                decision_code = decoded["decision_code"]
                safety_decision: SafetyDecision = decoded["safety_plane_decision"]
                approved = (
                    bool(decoded["approved"])
                    and decision_code == REASON_APPROVED
                    and safety_decision.approved
                )
                signature_valid = decision_code not in {
                    REASON_REJECTED_INVALID_SIGNATURE,
                    REASON_REJECTED_UNAUTHORIZED_SIGNER,
                    REASON_REJECTED_REPLAY_NONCE,
                    REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
                    REASON_REJECTED_INDETERMINATE,
                }

                receipt = OnChainReceipt(
                    approved=approved,
                    decision_code=decision_code,
                    decision_label=decode_reason_label(decision_code),
                    receipt_hash=decoded["receipt_hash"],
                    model_name=decoded["model_name"],
                    model_version=decoded["model_version"],
                    policy_id=decoded["policy_id"],
                    policy_version=decoded["policy_version"],
                    context_hash=decoded["context_hash"],
                    evidence_coverage=int(decoded["evidence_coverage"]),
                    risk_score=int(decoded["risk_score"]),
                    safety_plane_decision=safety_decision,
                    chain_id=chain_id,
                    gate_address=self.gate_address,
                    tx_hash=str(tx_hash),
                    block_number=block_number,
                    log_index=log_index,
                    proposal_id=proposal.proposal_id,
                    action_type=proposal.action_type,
                    signing_digest=signing_digest,
                    signature=signature_hex,
                    consent_scope=decoded["consent_scope"],
                    pii_commitment=decoded["pii_commitment"],
                    regulatory_trail_hash=decoded["regulatory_trail_hash"],
                    pinned_model_id=decoded["pinned_model_id"],
                    proposal_hash=decoded["proposal_hash"],
                    model_id=decoded["model_id"],
                    signature_valid=signature_valid,
                )

            self._verify_receipt_within_envelope(receipt, started_at=started_at)
            elapsed_ms = (time.monotonic() - started_at) * 1000.0
            envelope_result = self._envelope_enforcer.record_outcome(
                elapsed_ms,
                stage="completed",
                decision_code=receipt.decision_code,
                decision_label=receipt.decision_label,
            )
            if not envelope_result.within_envelope:
                return self._fail_closed_indeterminate_receipt(
                    proposal,
                    chain_id=chain_id,
                    signing_digest=signing_digest,
                    signature_hex=signature_hex,
                )
            return receipt
        except AbiArityMismatchError:
            raise
        except OperationalEnvelopeError as exc:
            elapsed_ms = (time.monotonic() - started_at) * 1000.0
            self._envelope_enforcer.record_outcome(
                elapsed_ms,
                stage=exc.stage,
                decision_code=self._operational_envelope.fallback_decision_code,
                decision_label=self._operational_envelope.fallback_decision_label,
                failure_reason=exc.failure_reason,
            )
            return self._fail_closed_indeterminate_receipt(
                proposal,
                chain_id=chain_id,
                signing_digest=signing_digest,
                signature_hex=signature_hex,
            )
        except Exception:
            elapsed_ms = (time.monotonic() - started_at) * 1000.0
            self._envelope_enforcer.record_outcome(
                elapsed_ms,
                stage="submit_proposal",
                decision_code=self._operational_envelope.fallback_decision_code,
                decision_label=self._operational_envelope.fallback_decision_label,
                failure_reason="rpc_unavailable",
            )
            return self._fail_closed_indeterminate_receipt(
                proposal,
                chain_id=chain_id,
                signing_digest=signing_digest,
                signature_hex=signature_hex,
            )

    @staticmethod
    def _attach_graph_digest_to_receipt(
        receipt: OnChainReceipt,
        graph_result: ArkheGraphResult | None,
    ) -> OnChainReceipt:
        if graph_result is None:
            return receipt
        return replace(
            receipt,
            graph_state_digest=graph_result.state_digest_sha256,
            graph_checkpoint_id=graph_result.checkpoint_id,
            graph_attachment_digests=graph_result.attachment_digests,
        )

    def propose_and_deliver(
        self,
        proposal: N1Proposal,
        *,
        attendant_callback: Callable[[N1Proposal, OnChainReceipt], HumanDecision] | None = None,
        override_signature: bytes | None = None,
        enforce_compliance: bool | None = None,
        compliance: ComplianceContext | None = None,
        use_compliance_endpoint: bool = True,
        idempotency_key: str | None = None,
        thread_id: str | None = None,
        step_input: str | None = None,
        attachments: Sequence[MultimodalAttachment] = (),
        resume_from_checkpoint: bool = False,
        aaca_receipt_ref: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        algorithm_id: str | None = None,
        require_aaca_admission: bool | None = None,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        algorithm_card_invalidated: bool = False,
    ) -> ProposalOutcome:
        """Submete a proposta ao `AgiN1GateFacade` com Effect Ledger idempotente e fail-closed."""
        start = time.perf_counter()
        graph_result = self._run_graph_turn(
            proposal,
            thread_id=thread_id,
            step_input=step_input,
            attachments=attachments,
            resume_from_checkpoint=resume_from_checkpoint,
        )
        effective_proposal = (
            self._bind_graph_digests_to_proposal(proposal, graph_result)
            if graph_result is not None
            else proposal
        )
        graph_fields: dict[str, Any] = {
            "graph_thread_id": graph_result.thread_id if graph_result is not None else None,
            "graph_checkpoint_id": graph_result.checkpoint_id if graph_result is not None else None,
            "graph_state_digest_sha256": (
                graph_result.state_digest_sha256 if graph_result is not None else None
            ),
            "graph_attachment_digests": (
                graph_result.attachment_digests if graph_result is not None else ()
            ),
            "graph_resumed_from_checkpoint": (
                graph_result.resumed_from_checkpoint if graph_result is not None else False
            ),
        }
        resolved_key = derive_proposal_idempotency_key(
            effective_proposal,
            gate_address=self.gate_address,
            explicit_key=idempotency_key,
        )
        effective_aaca_ref = (
            aaca_receipt_ref if aaca_receipt_ref is not None else self._default_aaca_receipt_ref
        )
        enforce_s5 = self._should_enforce_seam_s5(
            aaca_receipt_ref=aaca_receipt_ref,
            containment_level=containment_level,
            algorithm_id=algorithm_id,
            require_aaca_admission=require_aaca_admission,
        )
        if enforce_s5:
            s5_verdict = self.evaluate_seam_s5_admission(
                aaca_receipt_ref=effective_aaca_ref,
                containment_level=containment_level,
                algorithm_id=algorithm_id,
            )
            if not s5_verdict.admitted:
                blocked_aaca_receipt = self._attach_graph_digest_to_receipt(
                    self._fail_closed_aaca_receipt(
                        effective_proposal,
                        reason_label=s5_verdict.reason_code,
                    ),
                    graph_result,
                )
                return ProposalOutcome(
                    proposal=effective_proposal,
                    receipt=blocked_aaca_receipt,
                    forwarded_to_attendant=False,
                    human_decision=None,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    idempotency_key=resolved_key,
                    effect_state=None,
                    graph_result=graph_result,
                    **graph_fields,
                )

        if effective_aaca_ref is not None:
            reservation = self._effect_ledger.reserve(
                idempotency_key=resolved_key,
                proposal_id=effective_proposal.proposal_id,
                proposal_hash=effective_proposal.proposal_hash,
                gate_address=self.gate_address,
                algorithm_card_digest=effective_aaca_ref.algorithm_card_digest,
                gate_verdicts_digest=effective_aaca_ref.gate_verdicts_digest,
            )
        else:
            reservation = self._effect_ledger.reserve(
                idempotency_key=resolved_key,
                proposal_id=effective_proposal.proposal_id,
                proposal_hash=effective_proposal.proposal_hash,
                gate_address=self.gate_address,
            )

        if not reservation.can_dispatch:
            latency_ms = (time.perf_counter() - start) * 1000.0
            existing = reservation.record
            if reservation.status == EffectReservationStatus.REPLAY_COMMITTED:
                persisted_receipt = existing.receipt or self._fail_closed_indeterminate_receipt(
                    effective_proposal, chain_id=0
                )
                return ProposalOutcome(
                    proposal=effective_proposal,
                    receipt=persisted_receipt,
                    forwarded_to_attendant=existing.forwarded_to_attendant,
                    human_decision=existing.human_decision,
                    latency_ms=latency_ms,
                    idempotency_key=resolved_key,
                    effect_state=EffectLedgerState.COMMIT,
                    graph_result=graph_result,
                    **graph_fields,
                )
            if reservation.status == EffectReservationStatus.REPLAY_COMPENSATED:
                persisted_receipt = existing.receipt or self._fail_closed_indeterminate_receipt(
                    effective_proposal, chain_id=0
                )
                return ProposalOutcome(
                    proposal=effective_proposal,
                    receipt=persisted_receipt,
                    forwarded_to_attendant=False,
                    human_decision=None,
                    latency_ms=latency_ms,
                    idempotency_key=resolved_key,
                    effect_state=EffectLedgerState.COMPENSATE,
                    graph_result=graph_result,
                    **graph_fields,
                )
            if (
                reservation.status == EffectReservationStatus.BLOCKED_IN_FLIGHT
                and existing.state in (EffectLedgerState.PREPARE, EffectLedgerState.EXECUTE)
            ):
                reason_msg = (
                    "interrupted_prepare_requires_reconciliation"
                    if existing.state == EffectLedgerState.PREPARE
                    else "interrupted_or_concurrent_execution_requires_reconciliation"
                )
                try:
                    existing = self._effect_ledger.transition(
                        idempotency_key=resolved_key,
                        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                        expected_fence=existing.fence,
                        expected_from_state=existing.state,
                        reason=reason_msg,
                        forwarded_to_attendant=False,
                    )
                except EffectLedgerError:
                    reloaded = self._effect_ledger.get(resolved_key)
                    if reloaded is None:
                        raise
                    existing = reloaded
                    if existing.state == EffectLedgerState.EXECUTE:
                        try:
                            existing = self._effect_ledger.transition(
                                idempotency_key=resolved_key,
                                to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                                expected_fence=existing.fence,
                                expected_from_state=EffectLedgerState.EXECUTE,
                                reason="interrupted_or_concurrent_execution_requires_reconciliation",
                                forwarded_to_attendant=False,
                            )
                        except EffectLedgerError:
                            reloaded_after = self._effect_ledger.get(resolved_key)
                            if reloaded_after is None:
                                raise
                            existing = reloaded_after
                    if existing.state == EffectLedgerState.COMMIT:
                        persisted_receipt = (
                            existing.receipt
                            or self._fail_closed_indeterminate_receipt(proposal, chain_id=0)
                        )
                        return ProposalOutcome(
                            proposal=proposal,
                            receipt=persisted_receipt,
                            forwarded_to_attendant=existing.forwarded_to_attendant,
                            human_decision=existing.human_decision,
                            latency_ms=(time.perf_counter() - start) * 1000.0,
                            idempotency_key=resolved_key,
                            effect_state=EffectLedgerState.COMMIT,
                        )
                    if existing.state == EffectLedgerState.COMPENSATE:
                        persisted_receipt = (
                            existing.receipt
                            or self._fail_closed_indeterminate_receipt(proposal, chain_id=0)
                        )
                        return ProposalOutcome(
                            proposal=proposal,
                            receipt=persisted_receipt,
                            forwarded_to_attendant=False,
                            human_decision=None,
                            latency_ms=(time.perf_counter() - start) * 1000.0,
                            idempotency_key=resolved_key,
                            effect_state=EffectLedgerState.COMPENSATE,
                        )
            blocked_receipt = existing.receipt or self._fail_closed_indeterminate_receipt(
                effective_proposal, chain_id=0
            )
            return ProposalOutcome(
                proposal=effective_proposal,
                receipt=blocked_receipt,
                forwarded_to_attendant=False,
                human_decision=None,
                latency_ms=latency_ms,
                idempotency_key=resolved_key,
                effect_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                graph_result=graph_result,
                **graph_fields,
            )

        executing_record = self._effect_ledger.transition(
            idempotency_key=resolved_key,
            to_state=EffectLedgerState.EXECUTE,
            expected_fence=reservation.record.fence,
            expected_from_state=EffectLedgerState.PREPARE,
        )
        execute_fence = executing_record.fence

        try:
            if enforce_s5:
                receipt = self.submit_proposal(
                    effective_proposal,
                    override_signature=override_signature,
                    enforce_compliance=enforce_compliance,
                    compliance=compliance,
                    use_compliance_endpoint=use_compliance_endpoint,
                    aaca_receipt_ref=effective_aaca_ref,
                    containment_level=containment_level,
                    algorithm_id=algorithm_id,
                    require_aaca_admission=True,
                )
            else:
                receipt = self.submit_proposal(
                    effective_proposal,
                    override_signature=override_signature,
                    enforce_compliance=enforce_compliance,
                    compliance=compliance,
                    use_compliance_endpoint=use_compliance_endpoint,
                )
        except AbiArityMismatchError:
            self._effect_ledger.transition(
                idempotency_key=resolved_key,
                to_state=EffectLedgerState.COMPENSATE,
                expected_fence=execute_fence,
                expected_from_state=EffectLedgerState.EXECUTE,
                reason="abi_arity_mismatch_before_dispatch",
                forwarded_to_attendant=False,
            )
            raise
        except Exception as exc:
            indeterminate = self._attach_graph_digest_to_receipt(
                self._fail_closed_indeterminate_receipt(effective_proposal, chain_id=0),
                graph_result,
            )
            failure_reason_str = f"uncertain_submit_failure:{type(exc).__name__}:{exc}"
            if effective_aaca_ref is not None:
                s6_record = AacaReconciliationRecord(
                    operation_id=derive_operation_id(resolved_key),
                    idempotency_key=resolved_key,
                    status=AacaReconciliationStatus.EFFECT_FAILURE,
                    reconciled=False,
                    requires_hold=True,
                    requires_reaudit=True,
                    recommended_ledger_state="RECONCILIATION_REQUIRED",
                    reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                    reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{failure_reason_str}",
                    algorithm_card_digest=effective_aaca_ref.algorithm_card_digest,
                    gate_verdicts_digest=effective_aaca_ref.gate_verdicts_digest,
                    observed_algorithm_card_digest=observed_algorithm_card_digest,
                    observed_gate_verdicts_digest=observed_gate_verdicts_digest,
                    recorded_at_epoch=time.time(),
                )
                self._last_aaca_reconciliation = s6_record
                self._effect_ledger.transition(
                    idempotency_key=resolved_key,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    expected_fence=execute_fence,
                    expected_from_state=EffectLedgerState.EXECUTE,
                    reason=s6_record.reason,
                    receipt=indeterminate,
                    forwarded_to_attendant=False,
                    aaca_reconciliation=s6_record,
                )
            else:
                self._effect_ledger.transition(
                    idempotency_key=resolved_key,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    expected_fence=execute_fence,
                    expected_from_state=EffectLedgerState.EXECUTE,
                    reason=failure_reason_str,
                    receipt=indeterminate,
                    forwarded_to_attendant=False,
                )
            return ProposalOutcome(
                proposal=effective_proposal,
                receipt=indeterminate,
                forwarded_to_attendant=False,
                human_decision=None,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                idempotency_key=resolved_key,
                effect_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                graph_result=graph_result,
                **graph_fields,
            )

        receipt = self._attach_graph_digest_to_receipt(receipt, graph_result)
        envelope_result = self._envelope_enforcer.last_result
        latency_ms = (time.perf_counter() - start) * 1000.0

        # Falha incerta de transporte/timeout ou recibo não selado on-chain -> RECONCILIATION_REQUIRED.
        is_uncertain_failure = (
            envelope_result is not None and not envelope_result.within_envelope
        ) or (
            receipt.decision_code == REASON_REJECTED_INDETERMINATE
            and (receipt.tx_hash == ZERO_BYTES32 or receipt.receipt_hash == ZERO_BYTES32)
        )
        if is_uncertain_failure:
            failure_reason = (
                f"operational_envelope_violation:{envelope_result.failure_reason}"
                if envelope_result is not None and not envelope_result.within_envelope
                else "indeterminate_rpc_or_receipt_timeout"
            )
            if effective_aaca_ref is not None:
                s6_record = AacaReconciliationRecord(
                    operation_id=derive_operation_id(resolved_key),
                    idempotency_key=resolved_key,
                    status=AacaReconciliationStatus.EFFECT_FAILURE,
                    reconciled=False,
                    requires_hold=True,
                    requires_reaudit=True,
                    recommended_ledger_state="RECONCILIATION_REQUIRED",
                    reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                    reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{failure_reason}",
                    algorithm_card_digest=effective_aaca_ref.algorithm_card_digest,
                    gate_verdicts_digest=effective_aaca_ref.gate_verdicts_digest,
                    observed_algorithm_card_digest=observed_algorithm_card_digest,
                    observed_gate_verdicts_digest=observed_gate_verdicts_digest,
                    recorded_at_epoch=time.time(),
                )
                self._last_aaca_reconciliation = s6_record
                self._effect_ledger.transition(
                    idempotency_key=resolved_key,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    expected_fence=execute_fence,
                    expected_from_state=EffectLedgerState.EXECUTE,
                    reason=s6_record.reason,
                    receipt=receipt,
                    forwarded_to_attendant=False,
                    aaca_reconciliation=s6_record,
                )
            else:
                self._effect_ledger.transition(
                    idempotency_key=resolved_key,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    expected_fence=execute_fence,
                    expected_from_state=EffectLedgerState.EXECUTE,
                    reason=failure_reason,
                    receipt=receipt,
                    forwarded_to_attendant=False,
                )
            return ProposalOutcome(
                proposal=effective_proposal,
                receipt=receipt,
                forwarded_to_attendant=False,
                human_decision=None,
                latency_ms=latency_ms,
                idempotency_key=resolved_key,
                effect_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                graph_result=graph_result,
                operational_envelope=envelope_result,
                **graph_fields,
            )

        # Seam S6 (E -> B): exige digests observados pós-despacho e detecta ausência, divergência ou invalidação.
        norm_obs_card: str | None = None
        norm_obs_verdicts: str | None = None
        if effective_aaca_ref is not None:
            norm_obs_card = (
                observed_algorithm_card_digest.strip().lower()
                if isinstance(observed_algorithm_card_digest, str)
                and observed_algorithm_card_digest.strip()
                else None
            )
            norm_obs_verdicts = (
                observed_gate_verdicts_digest.strip().lower()
                if isinstance(observed_gate_verdicts_digest, str)
                and observed_gate_verdicts_digest.strip()
                else None
            )
            missing_observed = norm_obs_card is None or norm_obs_verdicts is None
            card_diverged = (
                not missing_observed and norm_obs_card != effective_aaca_ref.algorithm_card_digest
            )
            verdicts_diverged = (
                not missing_observed
                and norm_obs_verdicts != effective_aaca_ref.gate_verdicts_digest
            )
            if algorithm_card_invalidated or missing_observed or card_diverged or verdicts_diverged:
                updated_rec = self._effect_ledger.record_aaca_reconciliation(
                    idempotency_key=resolved_key,
                    observed_algorithm_card_digest=norm_obs_card,
                    observed_gate_verdicts_digest=norm_obs_verdicts,
                    algorithm_card_invalidated=algorithm_card_invalidated,
                    expected_fence=execute_fence,
                    expected_from_state=EffectLedgerState.EXECUTE,
                    receipt=receipt,
                )
                self._last_aaca_reconciliation = updated_rec.aaca_reconciliation
                unreconciled_receipt = self._attach_graph_digest_to_receipt(
                    self._fail_closed_aaca_receipt(
                        effective_proposal,
                        reason_label=REASON_REJECTED_UNRECONCILED_FAILURE,
                        chain_id=receipt.chain_id,
                    ),
                    graph_result,
                )
                return ProposalOutcome(
                    proposal=effective_proposal,
                    receipt=unreconciled_receipt,
                    forwarded_to_attendant=False,
                    human_decision=None,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    idempotency_key=resolved_key,
                    effect_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    graph_result=graph_result,
                    operational_envelope=envelope_result,
                    **graph_fields,
                )

        # Salvaguarda fail-closed: rejeições, REJECTED_INDETERMINATE, COMPLIANCE_VIOLATION e SAFETY_VETO nunca chegam ao atendente.
        blocked_codes = {
            REASON_REJECTED_INDETERMINATE,
            REASON_REJECTED_SAFETY_VETO,
            REASON_REJECTED_SAFETY_PLANE,
            REASON_REJECTED_COMPLIANCE_VIOLATION,
            REASON_SAFETY_VETO,
        }
        is_strictly_approved = (
            receipt.approved
            and receipt.decision_code == REASON_APPROVED
            and receipt.decision_code not in blocked_codes
            and receipt.safety_plane_decision.approved
        )
        if not is_strictly_approved:
            self._effect_ledger.transition(
                idempotency_key=resolved_key,
                to_state=EffectLedgerState.COMPENSATE,
                expected_fence=execute_fence,
                expected_from_state=EffectLedgerState.EXECUTE,
                reason=f"onchain_rejected:{receipt.decision_label}",
                receipt=receipt,
                forwarded_to_attendant=False,
            )
            return ProposalOutcome(
                proposal=effective_proposal,
                receipt=receipt,
                forwarded_to_attendant=False,
                human_decision=None,
                latency_ms=latency_ms,
                idempotency_key=resolved_key,
                effect_state=EffectLedgerState.COMPENSATE,
                graph_result=graph_result,
                operational_envelope=envelope_result,
                **graph_fields,
            )

        human_decision: HumanDecision | None = None
        if attendant_callback is not None:
            try:
                human_decision = attendant_callback(effective_proposal, receipt)
                validate_human_decision_binding(receipt, human_decision)
            except Exception as exc:
                attendant_err = f"attendant_delivery_uncertain:{type(exc).__name__}:{exc}"
                if effective_aaca_ref is not None:
                    s6_record = AacaReconciliationRecord(
                        operation_id=derive_operation_id(resolved_key),
                        idempotency_key=resolved_key,
                        status=AacaReconciliationStatus.EFFECT_FAILURE,
                        reconciled=False,
                        requires_hold=True,
                        requires_reaudit=True,
                        recommended_ledger_state="RECONCILIATION_REQUIRED",
                        reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                        reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{attendant_err}",
                        algorithm_card_digest=effective_aaca_ref.algorithm_card_digest,
                        gate_verdicts_digest=effective_aaca_ref.gate_verdicts_digest,
                        observed_algorithm_card_digest=observed_algorithm_card_digest,
                        observed_gate_verdicts_digest=observed_gate_verdicts_digest,
                        recorded_at_epoch=time.time(),
                    )
                    self._last_aaca_reconciliation = s6_record
                    self._effect_ledger.transition(
                        idempotency_key=resolved_key,
                        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                        expected_fence=execute_fence,
                        expected_from_state=EffectLedgerState.EXECUTE,
                        reason=s6_record.reason,
                        receipt=receipt,
                        forwarded_to_attendant=False,
                        aaca_reconciliation=s6_record,
                    )
                else:
                    self._effect_ledger.transition(
                        idempotency_key=resolved_key,
                        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                        expected_fence=execute_fence,
                        expected_from_state=EffectLedgerState.EXECUTE,
                        reason=attendant_err,
                        receipt=receipt,
                        forwarded_to_attendant=False,
                    )
                return ProposalOutcome(
                    proposal=effective_proposal,
                    receipt=receipt,
                    forwarded_to_attendant=False,
                    human_decision=None,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    idempotency_key=resolved_key,
                    effect_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                    graph_result=graph_result,
                    operational_envelope=envelope_result,
                    **graph_fields,
                )

        if effective_aaca_ref is not None:
            reconciled_s6 = AacaReconciliationRecord(
                operation_id=derive_operation_id(resolved_key),
                idempotency_key=resolved_key,
                status=AacaReconciliationStatus.RECONCILED,
                reconciled=True,
                requires_hold=False,
                requires_reaudit=False,
                recommended_ledger_state="Commit",
                reason_code="ADMITTED_AACA_SEAM_S6",
                reason="aaca_seam_s6_reconciled",
                algorithm_card_digest=effective_aaca_ref.algorithm_card_digest,
                gate_verdicts_digest=effective_aaca_ref.gate_verdicts_digest,
                observed_algorithm_card_digest=norm_obs_card,
                observed_gate_verdicts_digest=norm_obs_verdicts,
                recorded_at_epoch=time.time(),
            )
            self._last_aaca_reconciliation = reconciled_s6
            self._effect_ledger.transition(
                idempotency_key=resolved_key,
                to_state=EffectLedgerState.COMMIT,
                expected_fence=execute_fence,
                expected_from_state=EffectLedgerState.EXECUTE,
                receipt=receipt,
                human_decision=human_decision,
                forwarded_to_attendant=True,
                aaca_reconciliation=reconciled_s6,
            )
        else:
            self._effect_ledger.transition(
                idempotency_key=resolved_key,
                to_state=EffectLedgerState.COMMIT,
                expected_fence=execute_fence,
                expected_from_state=EffectLedgerState.EXECUTE,
                receipt=receipt,
                human_decision=human_decision,
                forwarded_to_attendant=True,
            )
        return ProposalOutcome(
            proposal=effective_proposal,
            receipt=receipt,
            forwarded_to_attendant=True,
            human_decision=human_decision,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            idempotency_key=resolved_key,
            effect_state=EffectLedgerState.COMMIT,
            graph_result=graph_result,
            operational_envelope=envelope_result,
            **graph_fields,
        )
