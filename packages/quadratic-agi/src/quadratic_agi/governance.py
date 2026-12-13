"""Governança RSI local via `arkhe_ann_py` e ponte IPC cognitiva do `arkhe-chain`.

Substitui a dependência arquivada `agi-core` por:
- Verificação criptográfica de pacotes RSI via `arkhe_ann_py.verify_rsi_evidence_bundle`.
- Consulta read-only isolada ao contrato IPC JSON stdin/stdout de
  `arkhe_runtime.bridge_worker` (sem sockets de rede nem credenciais de host).
- Delegação de checkpoints e rollback ao coordenador Rust/SQLite WAL via tokens
  imutáveis `CheckpointHandle` (sem armazenamento mutável de checkpoints em Python).
"""

from __future__ import annotations

import atexit
import copy
from dataclasses import dataclass, field, replace
from enum import Enum
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Mapping, Optional, Protocol, Sequence, runtime_checkable

import blake3

from ._bip340 import _bip340_verify
from .policy import NON_PRODUCTION_TAG, VerificationPolicy

try:
    import arkhe_ann_py  # type: ignore[import-not-found]

    HAS_ARKHE_ANN_PY = True
except ImportError:  # pragma: no cover - ambiente sem extensão PyO3 compilada
    arkhe_ann_py = None
    HAS_ARKHE_ANN_PY = False

_DOMAIN_CHECKPOINT = b"AKG:COGNITIVE:CHECKPOINT:v1\0"
_DOMAIN_LAYER_STATE = b"AKG:COGNITIVE:LAYER-STATE:v1\0"
_DOMAIN_HANDLE = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0"


class VerificationOutcome(str, Enum):
    """Resultado de verificação metacognitiva ou teleológica."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class MetacognitiveProfile:
    """Perfil metacognitivo avaliado pelo portão de governança."""

    metacognitive_accuracy: VerificationOutcome = VerificationOutcome.PASS
    error_recovery: VerificationOutcome = VerificationOutcome.PASS


class GovernanceError(RuntimeError):
    """Erro fail-closed de governança, verificação RSI ou ponte IPC."""


class GovernanceLeaseError(GovernanceError):
    """Alias compatível para falhas de aprovação de portão de governança."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serializa um objeto em JSON canônico UTF-8 compatível com Rust `serde_json`."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    """Retorna o resumo BLAKE3 hexadecimal (64 caracteres)."""
    return blake3.blake3(data).hexdigest()


@dataclass(frozen=True)
class CheckpointHandle:
    """Token opaco e imutável de checkpoint emitido pelo coordenador Rust/WAL.

    Não expõe payloads mutáveis nem permite alteração de estado em Python.
    """

    checkpoint_id: str
    handle_token: str
    digest: str
    layer_names: tuple[str, ...]


@runtime_checkable
class CheckpointCoordinator(Protocol):
    """Protocolo do coordenador Rust/WAL para delegação de rollback."""

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        """Solicita ao coordenador Rust/WAL a restauração verificada do checkpoint."""
        ...


class RustCheckpointCoordinatorClient:
    """Cliente fino que delega checkpoints e rollback ao store SQLite WAL do arkhe-kernel.

    Mantém apenas tokens opacos `CheckpointHandle` em Python; toda persistência,
    verificação de integridade BLAKE3 e estado do kill switch L2 residem em SQLite WAL.
    """

    def __init__(
        self,
        *,
        db_path: Optional[str | Path] = None,
        restore_hooks: Optional[Mapping[str, Callable[[Any], None]]] = None,
        capture_hooks: Optional[Mapping[str, Callable[[], Any]]] = None,
    ) -> None:
        self._owns_temp = db_path is None
        if db_path is None:
            tmp_dir = Path(tempfile.mkdtemp(prefix="quadratic_agi_wal_"))
            self._db_path = tmp_dir / "checkpoints.sqlite"
            atexit.register(self._cleanup_temp, tmp_dir)
        else:
            self._db_path = Path(db_path)
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._restore_hooks: Dict[str, Callable[[Any], None]] = dict(restore_hooks or {})
        self._capture_hooks: Dict[str, Callable[[], Any]] = dict(capture_hooks or {})
        self._init_schema()

    @staticmethod
    def _cleanup_temp(tmp_dir: Path) -> None:
        try:
            for child in tmp_dir.iterdir():
                child.unlink(missing_ok=True)
            tmp_dir.rmdir()
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cognitive_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    handle_token TEXT UNIQUE NOT NULL,
                    layer_names_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    live_state_digest TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cognitive_checkpoint_active (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    active_checkpoint_id TEXT,
                    active_handle_token TEXT,
                    active_digest TEXT,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS broker_global_kill_switch (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                    reason TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at_ns INTEGER NOT NULL DEFAULT 0,
                    epoch INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if conn.execute("SELECT 1 FROM cognitive_checkpoint_active WHERE id = 1").fetchone() is None:
                    conn.execute(
                        "INSERT INTO cognitive_checkpoint_active(id, active_checkpoint_id, active_handle_token, active_digest, updated_at) VALUES(1, NULL, NULL, NULL, 0)"
                    )
                if conn.execute("SELECT 1 FROM broker_global_kill_switch WHERE id = 1").fetchone() is None:
                    conn.execute(
                        "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch) VALUES(1, 0, '', '', 0, 0)"
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    @property
    def active_checkpoint_id(self) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return None if row is None else row[0]

    def register_layer(
        self,
        layer_name: str,
        restore_hook: Callable[[Any], None],
        capture_hook: Optional[Callable[[], Any]] = None,
    ) -> None:
        if not callable(restore_hook):
            raise TypeError(f"restore_hook para camada '{layer_name}' deve ser chamável.")
        self._restore_hooks[layer_name] = restore_hook
        if capture_hook is not None:
            if not callable(capture_hook):
                raise TypeError(f"capture_hook para camada '{layer_name}' deve ser chamável.")
            self._capture_hooks[layer_name] = capture_hook

    def save_checkpoint(
        self, checkpoint_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle:
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise GovernanceError("checkpoint_id deve ser uma string não vazia.")
        if not isinstance(layer_states, Mapping) or not layer_states:
            raise GovernanceError("layer_states deve ser um mapeamento não vazio.")

        layer_names = tuple(sorted(layer_states.keys()))
        payload_bytes = canonical_json_bytes(dict(layer_states))
        payload_digest = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': dict(layer_states)}))}"
        live_digest = f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + payload_bytes)}"
        handle_token = f"chk:{blake3_hex(_DOMAIN_HANDLE + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'payload_digest': payload_digest}))}"
        now = int(time.time())

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                ks = conn.execute("SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1").fetchone()
                if ks is None or ks[0] != 0:
                    raise GovernanceError(f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}")
                if conn.execute(
                    "SELECT 1 FROM cognitive_checkpoints WHERE checkpoint_id = ?",
                    (checkpoint_id,),
                ).fetchone() is not None:
                    raise GovernanceError(f"Checkpoint '{checkpoint_id}' já existe.")
                conn.execute(
                    """
                    INSERT INTO cognitive_checkpoints(
                        checkpoint_id, handle_token, layer_names_json,
                        payload_json, payload_digest, live_state_digest, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint_id,
                        handle_token,
                        json.dumps(list(layer_names)),
                        payload_bytes.decode("utf-8"),
                        payload_digest,
                        live_digest,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE cognitive_checkpoint_active
                    SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (checkpoint_id, handle_token, payload_digest, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        with self._connect() as conn:
            ks = conn.execute("SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1").fetchone()
            if ks is None or ks[0] != 0:
                raise GovernanceError(f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}")
            row = conn.execute(
                """
                SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest
                FROM cognitive_checkpoints WHERE checkpoint_id = ?
                """,
                (checkpoint_id,),
            ).fetchone()
            if row is None:
                raise GovernanceError(f"Checkpoint desconhecido para rollback: {checkpoint_id}")
            handle_token, layer_names_json, payload_json, payload_digest, live_digest = row

        layer_names = tuple(json.loads(layer_names_json))
        target_states = json.loads(payload_json)
        recomputed = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': target_states}))}"
        if not hmac.compare_digest(recomputed, payload_digest):
            raise GovernanceError(f"Checkpoint corrompido: {checkpoint_id}")

        missing = [lname for lname in layer_names if lname not in self._restore_hooks]
        if missing:
            raise GovernanceError(
                f"Cobertura de restauração incompleta para checkpoint '{checkpoint_id}': camadas ausentes {missing}"
            )

        for lname in layer_names:
            self._restore_hooks[lname](copy.deepcopy(target_states[lname]))

        if all(lname in self._capture_hooks for lname in layer_names):
            observed = {lname: self._capture_hooks[lname]() for lname in layer_names}
            observed_digest = f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + canonical_json_bytes(observed))}"
            if not hmac.compare_digest(observed_digest, live_digest):
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "UPDATE broker_global_kill_switch SET engaged = 1, reason = ?, updated_by = ?, epoch = epoch + 1 WHERE id = 1",
                        (f"post_restore_digest_mismatch:{checkpoint_id}", "quadratic-agi:coordinator"),
                    )
                    conn.execute("COMMIT;")
                raise GovernanceError(
                    f"Falha de verificação pós-rollback para '{checkpoint_id}'; L2 kill switch ativado."
                )

        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE cognitive_checkpoint_active
                SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                WHERE id = 1
                """,
                (checkpoint_id, handle_token, payload_digest, now),
            )
            conn.execute("COMMIT;")

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )


@dataclass(frozen=True)
class CognitionBridgeConfig:
    """Configuração do cliente IPC JSON stdin/stdout para `arkhe_runtime.bridge_worker`."""

    runtime_id: str = "quadratic-agi"
    python_bin: str = sys.executable
    runtime_dir: Optional[str] = None
    worker_module: str = "arkhe_runtime.bridge_worker"
    wall_timeout_secs: float = 5.0
    cpu_limit_secs: int = 2
    policy: VerificationPolicy = field(default_factory=VerificationPolicy.strict)
    allow_deterministic_fallback: Optional[bool] = None
    max_prediction_error: Optional[float] = None
    blocked_anchors: Optional[tuple[str, ...]] = None
    blocked_actions: tuple[str, ...] = (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )
    allowed_actions: tuple[str, ...] = (
        "MAINTAIN_STEADY_STATE",
        "OPTIMIZE_CONGESTION",
        "COLLECT_METRICS",
    )

    def __post_init__(self) -> None:
        effective_policy = self.policy
        effective_allow_fallback = (
            effective_policy.allow_deterministic_fallback
            if self.allow_deterministic_fallback is None
            else bool(self.allow_deterministic_fallback)
        )
        effective_max_error = (
            effective_policy.max_prediction_error
            if self.max_prediction_error is None
            else float(self.max_prediction_error)
        )
        effective_blocked_anchors = (
            effective_policy.blocked_anchors
            if self.blocked_anchors is None
            else tuple(self.blocked_anchors)
        )

        if (
            effective_allow_fallback != effective_policy.allow_deterministic_fallback
            or effective_max_error != effective_policy.max_prediction_error
            or effective_blocked_anchors != effective_policy.blocked_anchors
        ):
            effective_policy = replace(
                effective_policy,
                allow_deterministic_fallback=effective_allow_fallback,
                max_prediction_error=effective_max_error,
                blocked_anchors=effective_blocked_anchors,
            )

        object.__setattr__(self, "policy", effective_policy)
        object.__setattr__(self, "allow_deterministic_fallback", effective_allow_fallback)
        object.__setattr__(self, "max_prediction_error", effective_max_error)
        object.__setattr__(self, "blocked_anchors", effective_blocked_anchors)

    @classmethod
    def from_env(
        cls,
        runtime_id: str = "quadratic-agi",
        *,
        policy: Optional[VerificationPolicy] = None,
    ) -> "CognitionBridgeConfig":
        base_policy = policy if policy is not None else VerificationPolicy.strict()
        runtime_dir = os.environ.get("ARKHE_RUNTIME_DIR") or None
        raw_allow_fallback = os.environ.get("ARKHE_BRIDGE_ALLOW_FALLBACK")
        if raw_allow_fallback is not None and raw_allow_fallback.strip():
            allow_fallback = raw_allow_fallback.strip().lower() in {"1", "true", "yes", "on"}
        else:
            allow_fallback = base_policy.allow_deterministic_fallback

        raw_max_error = os.environ.get("ARKHE_BRIDGE_MAX_PREDICTION_ERROR")
        if raw_max_error is not None and raw_max_error.strip():
            max_prediction_error = float(raw_max_error)
        else:
            max_prediction_error = base_policy.max_prediction_error

        return cls(
            runtime_id=runtime_id,
            python_bin=os.environ.get("ARKHE_PYTHON_BIN", sys.executable),
            runtime_dir=runtime_dir,
            wall_timeout_secs=float(os.environ.get("ARKHE_BRIDGE_TIMEOUT_SECS", "5.0")),
            cpu_limit_secs=max(1, int(os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2"))),
            policy=base_policy,
            allow_deterministic_fallback=allow_fallback,
            max_prediction_error=max_prediction_error,
        )


@dataclass(frozen=True)
class CognitiveDecision:
    """Resposta normalizada do contrato IPC `arkhe_runtime.bridge_worker`."""

    anchor: str
    action: str
    saturation: float
    goal: str
    prediction_error: float
    horizon: int
    env_keys_seen: Sequence[str] = field(default_factory=tuple)
    fallback_used: bool = False
    l4_gate_allowed: bool = True


@dataclass(frozen=True)
class GateVerificationResult:
    """Resultado consolidado da verificação de governança via `arkhe_ann_py` + ponte IPC."""

    allowed: bool
    checkpoint_digest: str
    accumulator_hash: str
    winding_index: int
    cognitive_decision: CognitiveDecision
    lease_id: str
    ledger_entry_hash: str
    policy_digest: str = ""


def _is_non_production_evidence_bundle(bundle: Mapping[str, Any] | str) -> bool:
    """Detecta marcação explícita de artefato não produtivo em pacotes RSI."""
    data: Any = bundle
    if isinstance(bundle, str):
        try:
            data = json.loads(bundle)
        except Exception:
            return False
    if not isinstance(data, Mapping):
        return False
    if data.get("non_production") is True:
        return True
    nostr_event = data.get("nostr_event")
    if isinstance(nostr_event, Mapping):
        tags = nostr_event.get("tags")
        if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
            for tag in tags:
                if (
                    isinstance(tag, Sequence)
                    and not isinstance(tag, (str, bytes, bytearray))
                    and len(tag) >= 2
                ):
                    key = str(tag[0]).strip().lower()
                    val = str(tag[1]).strip().lower()
                    if key == NON_PRODUCTION_TAG[0] and val == NON_PRODUCTION_TAG[1]:
                        return True
                    if key == "policy_profile" and val != "strict":
                        return True
    return False


_RSI_STEP_DELTA_SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
_FIXED_POINT_SCALE = 1_000_000
_DEFAULT_MAX_GRAD_NORM_FP = 10_000 * _FIXED_POINT_SCALE
_NOSTR_KIND_RSI_EVIDENCE = 39000
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1
_U64_MAX = (1 << 64) - 1
_HEX_LOWER_CHARS = frozenset("0123456789abcdef")

_DEFAULT_CONVERGENCE_BOUNDS: Dict[str, int] = {
    "max_entropy_fp": 100 * _FIXED_POINT_SCALE,
    "max_loss_delta_fp": 100_000,
    "max_weight_norm_fp": 100 * _FIXED_POINT_SCALE,
    "min_entropy_fp": 0,
}

_BUNDLE_REQUIRED_KEYS = frozenset(
    {
        "convergence_bounds",
        "dim",
        "final_accumulator_hash",
        "mode",
        "n_samples",
        "nostr_event",
        "optimizer",
        "quasi_periodic_modulus",
        "schema_version",
        "script_version",
        "seed",
        "steps",
    }
)
_BOUNDS_KEYS = frozenset(
    {
        "max_entropy_fp",
        "max_loss_delta_fp",
        "max_weight_norm_fp",
        "min_entropy_fp",
    }
)
_STEP_RECORD_KEYS = frozenset(
    {
        "accumulator_hash",
        "delta_digest",
        "payload",
        "previous_accumulator_hash",
        "winding_index",
    }
)
_STEP_PAYLOAD_KEYS = frozenset(
    {
        "effective_rank_e6",
        "entropy_e6",
        "grad_norm_e6",
        "loss_delta_e6",
        "loss_e6",
        "metric_delta_hash",
        "mode",
        "optimizer",
        "param_delta_hash",
        "purity_e6",
        "schema_version",
        "script_version",
        "step_index",
        "visibility_e6",
        "weight_norm_e6",
    }
)
_NOSTR_EVENT_KEYS = frozenset(
    {"content", "created_at", "id", "kind", "pubkey", "sig", "tags"}
)
_NOSTR_CONTENT_ALLOWED_KEYS = frozenset(
    {
        "accumulator_hash",
        "bundle_header_digest",
        "delta_bundle_digest",
        "dim",
        "effective_rank",
        "lambda_ratio",
        "mode",
        "policy_digest",
        "purity",
        "s_measure",
        "schema_version",
        "state_digest",
        "timestamp",
        "version",
        "visibility",
    }
)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_lowercase_hex(value: Any, expected_len: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == expected_len
        and all(ch in _HEX_LOWER_CHARS for ch in value)
    )


def _parse_digest_hex(field_name: str, value: Any) -> bytes:
    if not _is_lowercase_hex(value, 64):
        raise GovernanceLeaseError(f"[InvalidDigest] invalid_digest:{field_name}")
    return bytes.fromhex(value)


def _scale_nostr_metric(value: Any) -> int:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise GovernanceLeaseError("[UnsignedOrUnboundTelemetry] non_finite_nostr_metric")
    fval = float(value)
    if not math.isfinite(fval):
        raise GovernanceLeaseError("[UnsignedOrUnboundTelemetry] non_finite_nostr_metric")
    scaled = int(round(fval * float(_FIXED_POINT_SCALE)))
    if scaled < _I64_MIN or scaled > _I64_MAX:
        raise GovernanceLeaseError("[UnsignedOrUnboundTelemetry] nostr_metric_overflow")
    return scaled


def _extract_convergence_bounds(raw: Any, *, invalid_reason: str) -> Dict[str, int]:
    if isinstance(raw, Mapping):
        if set(raw.keys()) != _BOUNDS_KEYS:
            raise GovernanceLeaseError(f"[Serialization] campos inválidos em convergence_bounds")
        data = {k: raw[k] for k in _BOUNDS_KEYS}
    elif all(hasattr(raw, k) for k in _BOUNDS_KEYS):
        data = {k: getattr(raw, k) for k in _BOUNDS_KEYS}
    else:
        raise GovernanceLeaseError(f"[PolicyCeilingExceeded] {invalid_reason}")

    for key in _BOUNDS_KEYS:
        if not _is_strict_int(data[key]):
            raise GovernanceLeaseError(f"[PolicyCeilingExceeded] {invalid_reason}")

    max_weight_norm_fp = int(data["max_weight_norm_fp"])
    max_loss_delta_fp = int(data["max_loss_delta_fp"])
    min_entropy_fp = int(data["min_entropy_fp"])
    max_entropy_fp = int(data["max_entropy_fp"])

    if (
        max_weight_norm_fp < 0
        or max_weight_norm_fp > _U64_MAX
        or min_entropy_fp < 0
        or min_entropy_fp > _U64_MAX
        or max_entropy_fp < 0
        or max_entropy_fp > _U64_MAX
        or max_loss_delta_fp < _I64_MIN
        or max_loss_delta_fp > _I64_MAX
        or min_entropy_fp > max_entropy_fp
    ):
        raise GovernanceLeaseError(f"[PolicyCeilingExceeded] {invalid_reason}")

    return {
        "max_entropy_fp": max_entropy_fp,
        "max_loss_delta_fp": max_loss_delta_fp,
        "max_weight_norm_fp": max_weight_norm_fp,
        "min_entropy_fp": min_entropy_fp,
    }


@runtime_checkable
class RsiEvidenceVerifier(Protocol):
    """Protocolo plugável para verificação criptográfica de pacotes RSI v2."""

    def verify(
        self,
        bundle: Mapping[str, Any] | str,
        *,
        bounds: Any = None,
    ) -> Dict[str, Any]:
        """Verifica o pacote RSI e retorna o estado final do acumulador."""
        ...


class ArkheAnnPyVerifier:
    """Verificador RSI respaldado pela extensão PyO3 opcional `arkhe_ann_py`."""

    def verify(
        self,
        bundle: Mapping[str, Any] | str,
        *,
        bounds: Any = None,
    ) -> Dict[str, Any]:
        if not HAS_ARKHE_ANN_PY or arkhe_ann_py is None:
            raise GovernanceError(
                "Extensão PyO3 `arkhe_ann_py` indisponível; use `PurePythonRsiVerifier`."
            )
        bundle_json = (
            bundle
            if isinstance(bundle, str)
            else json.dumps(bundle, sort_keys=True, separators=(",", ":"))
        )
        try:
            if bounds is not None:
                state = arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(bundle_json, bounds)
            else:
                state = arkhe_ann_py.verify_rsi_evidence_bundle(bundle_json)
        except Exception as exc:
            raise GovernanceLeaseError(f"Verificação RSI falhou em arkhe_ann_py: {exc}") from exc

        return {
            "accumulator_hash": str(state.accumulator_hash_hex),
            "winding_index": int(state.winding_index),
            "invariant_roots_count": len(state.invariant_roots),
        }


class PurePythonRsiVerifier:
    """Verificador RSI v2 puro em Python compatível bit a bit com `arkhe-ann-spec`."""

    def __init__(
        self,
        *,
        max_grad_norm_fp: int = _DEFAULT_MAX_GRAD_NORM_FP,
    ) -> None:
        self.max_grad_norm_fp = int(max_grad_norm_fp)

    def verify(
        self,
        bundle: Mapping[str, Any] | str,
        *,
        bounds: Any = None,
    ) -> Dict[str, Any]:
        if isinstance(bundle, str):
            try:
                data = json.loads(bundle)
            except Exception as exc:
                raise GovernanceLeaseError(f"[Serialization] {exc}") from exc
        elif isinstance(bundle, Mapping):
            data = dict(bundle)
        else:
            raise GovernanceLeaseError("[Serialization] pacote RSI deve ser objeto JSON.")

        if not isinstance(data, dict):
            raise GovernanceLeaseError("[Serialization] pacote RSI deve ser objeto JSON.")

        if set(data.keys()) != _BUNDLE_REQUIRED_KEYS:
            raise GovernanceLeaseError(
                "[Serialization] campos ausentes ou desconhecidos no pacote RSI."
            )

        schema_version = data["schema_version"]
        if not isinstance(schema_version, str):
            raise GovernanceLeaseError("[Serialization] schema_version deve ser string.")
        if schema_version != _RSI_STEP_DELTA_SCHEMA_VERSION:
            raise GovernanceLeaseError(
                "[UnsupportedSchemaVersion] unsupported_schema_version"
            )

        dim = data["dim"]
        if not _is_strict_int(dim) or dim <= 0 or dim > _U64_MAX:
            raise GovernanceLeaseError("[Serialization] invalid_dim")

        n_samples = data["n_samples"]
        if not _is_strict_int(n_samples) or n_samples <= 0 or n_samples > _U64_MAX:
            raise GovernanceLeaseError("[Serialization] invalid_n_samples")

        seed = data["seed"]
        if not _is_strict_int(seed) or seed < 0 or seed > _U64_MAX:
            raise GovernanceLeaseError("[Serialization] invalid_seed")

        modulus = data["quasi_periodic_modulus"]
        if not _is_strict_int(modulus) or modulus <= 0 or modulus > _U64_MAX:
            raise GovernanceLeaseError("[InvalidModulus] invalid_modulus")

        mode = data["mode"]
        optimizer = data["optimizer"]
        script_version = data["script_version"]
        if (
            not isinstance(mode, str)
            or not isinstance(optimizer, str)
            or not isinstance(script_version, str)
        ):
            raise GovernanceLeaseError("[Serialization] metadados textuais inválidos no pacote.")

        steps = data["steps"]
        if not isinstance(steps, list) or not steps:
            raise GovernanceLeaseError("[EmptySteps] empty_steps")

        committed_bounds = _extract_convergence_bounds(
            data["convergence_bounds"],
            invalid_reason="invalid_convergence_bounds",
        )
        policy_ceiling = (
            dict(_DEFAULT_CONVERGENCE_BOUNDS)
            if bounds is None
            else _extract_convergence_bounds(
                bounds,
                invalid_reason="invalid_policy_ceiling",
            )
        )
        if committed_bounds["max_weight_norm_fp"] > policy_ceiling["max_weight_norm_fp"]:
            raise GovernanceLeaseError(
                "[PolicyCeilingExceeded] policy_ceiling_max_weight_norm_exceeded"
            )
        if committed_bounds["max_loss_delta_fp"] > policy_ceiling["max_loss_delta_fp"]:
            raise GovernanceLeaseError(
                "[PolicyCeilingExceeded] policy_ceiling_max_loss_delta_exceeded"
            )
        if committed_bounds["min_entropy_fp"] < policy_ceiling["min_entropy_fp"]:
            raise GovernanceLeaseError(
                "[PolicyCeilingExceeded] policy_ceiling_min_entropy_exceeded"
            )
        if committed_bounds["max_entropy_fp"] > policy_ceiling["max_entropy_fp"]:
            raise GovernanceLeaseError(
                "[PolicyCeilingExceeded] policy_ceiling_max_entropy_exceeded"
            )

        acc_hash = b"\x00" * 32
        winding_index = 0
        concatenated_delta_digests = bytearray()
        prev_loss_e6: Optional[int] = None

        for idx, record in enumerate(steps):
            expected_step = idx + 1
            if not isinstance(record, Mapping) or set(record.keys()) != _STEP_RECORD_KEYS:
                raise GovernanceLeaseError(
                    f"[Serialization] registro de passo inválido no passo {expected_step}."
                )

            payload = record["payload"]
            if not isinstance(payload, Mapping) or set(payload.keys()) != _STEP_PAYLOAD_KEYS:
                raise GovernanceLeaseError(
                    f"[Serialization] payload inválido no passo {expected_step}."
                )

            for int_field in (
                "effective_rank_e6",
                "entropy_e6",
                "grad_norm_e6",
                "loss_delta_e6",
                "loss_e6",
                "purity_e6",
                "step_index",
                "visibility_e6",
                "weight_norm_e6",
            ):
                val = payload[int_field]
                if not _is_strict_int(val):
                    raise GovernanceLeaseError(
                        f"[Serialization] campo inteiro inválido '{int_field}' no passo {expected_step}."
                    )

            for str_field in (
                "metric_delta_hash",
                "mode",
                "optimizer",
                "param_delta_hash",
                "schema_version",
                "script_version",
            ):
                if not isinstance(payload[str_field], str):
                    raise GovernanceLeaseError(
                        f"[Serialization] campo textual inválido '{str_field}' no passo {expected_step}."
                    )

            if payload["schema_version"] != _RSI_STEP_DELTA_SCHEMA_VERSION:
                raise GovernanceLeaseError(
                    "[UnsupportedSchemaVersion] unsupported_schema_version"
                )
            if payload["mode"] != mode:
                raise GovernanceLeaseError(
                    f"[StepMetadataMismatch] step={expected_step}: step_mode_mismatch"
                )
            if payload["optimizer"] != optimizer:
                raise GovernanceLeaseError(
                    f"[StepMetadataMismatch] step={expected_step}: step_optimizer_mismatch"
                )
            if payload["script_version"] != script_version:
                raise GovernanceLeaseError(
                    f"[StepMetadataMismatch] step={expected_step}: step_script_version_mismatch"
                )
            if payload["step_index"] != expected_step:
                raise GovernanceLeaseError(
                    f"[StepIndexMismatch] step={expected_step}: step_index_mismatch"
                )

            _parse_digest_hex("param_delta_hash", payload["param_delta_hash"])

            # Validação física e limites inteiros por passo
            entropy_e6 = int(payload["entropy_e6"])
            weight_norm_e6 = int(payload["weight_norm_e6"])
            grad_norm_e6 = int(payload["grad_norm_e6"])
            purity_e6 = int(payload["purity_e6"])
            visibility_e6 = int(payload["visibility_e6"])
            effective_rank_e6 = int(payload["effective_rank_e6"])
            loss_e6 = int(payload["loss_e6"])
            loss_delta_e6 = int(payload["loss_delta_e6"])

            if entropy_e6 < 0:
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: negative_entropy_e6"
                )
            if weight_norm_e6 < 0:
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: negative_weight_norm_e6"
                )
            if grad_norm_e6 < 0:
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: negative_grad_norm_e6"
                )
            if grad_norm_e6 > self.max_grad_norm_fp:
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: grad_norm_exceeds_max"
                )
            if not (0 <= purity_e6 <= _FIXED_POINT_SCALE):
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: purity_out_of_bounds"
                )
            if not (0 <= visibility_e6 <= _FIXED_POINT_SCALE):
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: visibility_out_of_bounds"
                )
            if not (1 <= effective_rank_e6 <= dim * _FIXED_POINT_SCALE):
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: effective_rank_out_of_bounds"
                )
            if prev_loss_e6 is not None:
                delta = loss_e6 - prev_loss_e6
                if delta > committed_bounds["max_loss_delta_fp"] + 1:
                    raise GovernanceLeaseError(
                        f"[ConvergenceViolation] step={expected_step}: consecutive_loss_delta_exceeds_max"
                    )
                if abs(loss_delta_e6 - delta) > 1:
                    raise GovernanceLeaseError(
                        f"[ConvergenceViolation] step={expected_step}: loss_delta_inconsistent"
                    )

            # Verificação de metric_delta_hash
            declared_metric_hash = _parse_digest_hex(
                "metric_delta_hash", payload["metric_delta_hash"]
            )
            canonical_metrics = {
                "effective_rank_e6": effective_rank_e6,
                "entropy_e6": entropy_e6,
                "grad_norm_e6": grad_norm_e6,
                "loss_delta_e6": loss_delta_e6,
                "loss_e6": loss_e6,
                "purity_e6": purity_e6,
                "visibility_e6": visibility_e6,
                "weight_norm_e6": weight_norm_e6,
            }
            computed_metric_hash = blake3.blake3(
                canonical_json_bytes(canonical_metrics)
            ).digest()
            if not hmac.compare_digest(declared_metric_hash, computed_metric_hash):
                raise GovernanceLeaseError(
                    f"[MetricDeltaHashMismatch] step={expected_step}: metric_delta_hash_mismatch"
                )

            # Verificação de delta_digest
            canonical_delta = canonical_json_bytes(dict(payload))
            computed_delta_digest = blake3.blake3(canonical_delta).digest()
            declared_delta_digest = _parse_digest_hex("delta_digest", record["delta_digest"])
            if not hmac.compare_digest(declared_delta_digest, computed_delta_digest):
                raise GovernanceLeaseError(
                    f"[DeltaDigestMismatch] step={expected_step}: delta_digest_mismatch"
                )
            concatenated_delta_digests.extend(computed_delta_digest)

            # Verificação de previous_accumulator_hash
            declared_prev_hash = _parse_digest_hex(
                "previous_accumulator_hash", record["previous_accumulator_hash"]
            )
            if not hmac.compare_digest(declared_prev_hash, acc_hash):
                raise GovernanceLeaseError(
                    f"[PreviousAccumulatorHashMismatch] step={expected_step}: previous_accumulator_hash_mismatch"
                )

            # Limites de convergência do passo
            if (
                weight_norm_e6 > committed_bounds["max_weight_norm_fp"]
                or loss_delta_e6 > committed_bounds["max_loss_delta_fp"]
                or entropy_e6 < committed_bounds["min_entropy_fp"]
                or entropy_e6 > committed_bounds["max_entropy_fp"]
            ):
                raise GovernanceLeaseError(
                    f"[ConvergenceViolation] step={expected_step}: step_convergence_bounds_violated"
                )

            # Transição BLAKE3 do acumulador quase-periódico
            next_index = (winding_index + 1) % modulus
            record_winding_index = record["winding_index"]
            if not _is_strict_int(record_winding_index) or record_winding_index != next_index:
                raise GovernanceLeaseError(
                    f"[WindingIndexMismatch] step={expected_step}: winding_index_mismatch"
                )

            next_hash = blake3.blake3(
                acc_hash + int(next_index).to_bytes(8, "big", signed=False) + canonical_delta
            ).digest()
            declared_acc_hash = _parse_digest_hex(
                "accumulator_hash", record["accumulator_hash"]
            )
            if not hmac.compare_digest(declared_acc_hash, next_hash):
                raise GovernanceLeaseError(
                    f"[AccumulatorHashMismatch] step={expected_step}: accumulator_hash_mismatch"
                )

            acc_hash = next_hash
            winding_index = next_index
            prev_loss_e6 = loss_e6

        # Verificação de final_accumulator_hash
        declared_final_hash = _parse_digest_hex(
            "final_accumulator_hash", data["final_accumulator_hash"]
        )
        if not hmac.compare_digest(declared_final_hash, acc_hash):
            raise GovernanceLeaseError(
                "[FinalAccumulatorHashMismatch] final_accumulator_hash_mismatch"
            )

        # Verificação NIP-01 + BIP-340 kind:39000
        nostr = data["nostr_event"]
        if not isinstance(nostr, Mapping) or set(nostr.keys()) != _NOSTR_EVENT_KEYS:
            raise GovernanceLeaseError(
                "[Serialization] campos ausentes ou desconhecidos em nostr_event."
            )

        kind = nostr["kind"]
        if not _is_strict_int(kind) or kind < 0:
            raise GovernanceLeaseError("[Serialization] kind inválido em nostr_event.")
        if kind != _NOSTR_KIND_RSI_EVIDENCE:
            raise GovernanceLeaseError("[InvalidNostrKind] invalid_nostr_kind")

        created_at = nostr["created_at"]
        if not _is_strict_int(created_at) or created_at < 0 or created_at > _U64_MAX:
            raise GovernanceLeaseError("[Serialization] created_at inválido em nostr_event.")

        tags = nostr["tags"]
        if not isinstance(tags, list) or any(
            not isinstance(tag, list) or any(not isinstance(item, str) for item in tag)
            for tag in tags
        ):
            raise GovernanceLeaseError("[Serialization] tags inválidas em nostr_event.")

        content_str = nostr["content"]
        if not isinstance(content_str, str):
            raise GovernanceLeaseError("[Serialization] content deve ser string em nostr_event.")

        event_id_hex = nostr["id"]
        pubkey_hex = nostr["pubkey"]
        sig_hex = nostr["sig"]
        if not _is_lowercase_hex(event_id_hex, 64):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_event_id"
            )
        if not _is_lowercase_hex(pubkey_hex, 64):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_pubkey"
            )
        if not _is_lowercase_hex(sig_hex, 128):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_signature"
            )

        nip01_serialized = json.dumps(
            [0, pubkey_hex, created_at, kind, tags, content_str],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        expected_event_id_bytes = hashlib.sha256(nip01_serialized).digest()
        if not hmac.compare_digest(event_id_hex, expected_event_id_bytes.hex()):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_event_id_mismatch"
            )

        if not _bip340_verify(expected_event_id_bytes, pubkey_hex, sig_hex):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_signature"
            )

        # Validação do conteúdo JSON vinculado ao evento Nostr
        try:
            content = json.loads(content_str)
        except Exception as exc:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_content_json"
            ) from exc

        if not isinstance(content, dict) or not set(content.keys()).issubset(
            _NOSTR_CONTENT_ALLOWED_KEYS
        ):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] invalid_nostr_content_json"
            )

        if content.get("schema_version") != _RSI_STEP_DELTA_SCHEMA_VERSION:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_schema_version_mismatch"
            )

        declared_state_digest_raw = content.get("state_digest")
        if declared_state_digest_raw is None:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] missing_nostr_state_digest"
            )
        declared_state_digest = _parse_digest_hex(
            "nostr_event.state_digest", declared_state_digest_raw
        )

        bundle_header_digest_raw = content.get("bundle_header_digest")
        declared_header_digest = _parse_digest_hex(
            "nostr_event.bundle_header_digest", bundle_header_digest_raw
        )

        timestamp = content.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] empty_nostr_timestamp"
            )

        content_dim = content.get("dim")
        content_mode = content.get("mode")
        content_version = content.get("version")
        if not _is_strict_int(content_dim) or content_dim != dim:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_dim_mismatch"
            )
        if not isinstance(content_mode, str) or content_mode != mode:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_mode_mismatch"
            )
        if not isinstance(content_version, str) or content_version != script_version:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_version_mismatch"
            )

        nostr_state: Dict[str, Any] = {
            "bundle_header_digest": bundle_header_digest_raw,
            "dim": content_dim,
            "effective_rank_e6": _scale_nostr_metric(content.get("effective_rank")),
            "mode": content_mode,
            "purity_e6": _scale_nostr_metric(content.get("purity")),
            "s_measure_e6": _scale_nostr_metric(content.get("s_measure")),
            "timestamp": timestamp,
            "version": content_version,
            "visibility_e6": _scale_nostr_metric(content.get("visibility")),
        }
        if content.get("lambda_ratio") is not None:
            nostr_state["lambda_ratio_e6"] = _scale_nostr_metric(content["lambda_ratio"])

        computed_state_digest = blake3.blake3(canonical_json_bytes(nostr_state)).digest()
        if not hmac.compare_digest(declared_state_digest, computed_state_digest):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_state_digest_mismatch"
            )

        declared_nostr_acc_raw = content.get("accumulator_hash")
        if declared_nostr_acc_raw is None:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] missing_nostr_accumulator_hash"
            )
        declared_nostr_acc = _parse_digest_hex(
            "nostr_event.accumulator_hash", declared_nostr_acc_raw
        )
        if not hmac.compare_digest(declared_nostr_acc, acc_hash):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_accumulator_hash_mismatch"
            )

        declared_bundle_digest_raw = content.get("delta_bundle_digest")
        if declared_bundle_digest_raw is None:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] missing_nostr_delta_bundle_digest"
            )
        declared_bundle_digest = _parse_digest_hex(
            "nostr_event.delta_bundle_digest", declared_bundle_digest_raw
        )
        computed_bundle_digest = blake3.blake3(bytes(concatenated_delta_digests)).digest()
        if not hmac.compare_digest(declared_bundle_digest, computed_bundle_digest):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_delta_bundle_digest_mismatch"
            )

        declared_policy_digest_raw = content.get("policy_digest")
        if declared_policy_digest_raw is None:
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] missing_nostr_policy_digest"
            )
        declared_policy_digest = _parse_digest_hex(
            "nostr_event.policy_digest", declared_policy_digest_raw
        )
        computed_policy_digest = blake3.blake3(
            canonical_json_bytes(committed_bounds)
        ).digest()
        if not hmac.compare_digest(declared_policy_digest, computed_policy_digest):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_policy_digest_mismatch"
            )

        computed_header_digest = blake3.blake3(
            canonical_json_bytes(
                {
                    "dim": dim,
                    "mode": mode,
                    "n_samples": n_samples,
                    "optimizer": optimizer,
                    "quasi_periodic_modulus": modulus,
                    "schema_version": schema_version,
                    "script_version": script_version,
                    "seed": seed,
                    "step_count": len(steps),
                }
            )
        ).digest()
        if not hmac.compare_digest(declared_header_digest, computed_header_digest):
            raise GovernanceLeaseError(
                "[UnsignedOrUnboundTelemetry] nostr_bundle_header_digest_mismatch"
            )

        return {
            "accumulator_hash": acc_hash.hex(),
            "winding_index": winding_index,
            "invariant_roots_count": len(steps),
        }


def get_default_rsi_verifier() -> RsiEvidenceVerifier:
    """Seleciona `ArkheAnnPyVerifier` quando disponível ou `PurePythonRsiVerifier` como fallback."""
    if HAS_ARKHE_ANN_PY and arkhe_ann_py is not None:
        return ArkheAnnPyVerifier()
    return PurePythonRsiVerifier()


def verify_rsi_evidence(
    bundle: Mapping[str, Any] | str,
    *,
    bounds: Any = None,
    verifier: Optional[RsiEvidenceVerifier] = None,
) -> Dict[str, Any]:
    """Verifica um pacote RSI v2 usando `arkhe_ann_py` quando disponível ou o verificador puro em Python.

    Falha de forma fechada com `GovernanceLeaseError` em caso de pacote inválido ou adulterado.
    """
    active_verifier = verifier if verifier is not None else get_default_rsi_verifier()
    return active_verifier.verify(bundle, bounds=bounds)


def _deterministic_fallback_decision(
    telemetry: Mapping[str, float],
    external_goal: Optional[str] = None,
) -> CognitiveDecision:
    cpu = float(telemetry.get("cpu_usage", 0.0))
    latency = float(telemetry.get("network_latency", 0.0))
    if cpu > 85.0 or latency > 400.0:
        anchor = "CRITICAL_STRESS"
        action = "SHED_LIGHT_LOAD"
    elif cpu < 15.0 and latency < 50.0:
        anchor = "NOMINAL_IDLE"
        action = "MAINTAIN_STEADY_STATE"
    else:
        anchor = "NOMINAL_ACTIVE"
        action = "MAINTAIN_STEADY_STATE"
    return CognitiveDecision(
        anchor=anchor,
        action=action,
        saturation=min(1.0, max(0.0, cpu / 100.0)),
        goal=external_goal or "MAINTAIN_STABILITY",
        prediction_error=float("nan"),
        horizon=1,
        env_keys_seen=(),
        fallback_used=True,
    )


class CognitionBridgeClient:
    """Cliente IPC isolado para `arkhe_runtime.bridge_worker` (JSON stdin/stdout) + `arkhe_ann_py`."""

    def __init__(
        self,
        config: Optional[CognitionBridgeConfig] = None,
        *,
        policy: Optional[VerificationPolicy] = None,
    ) -> None:
        if config is None:
            self.config = CognitionBridgeConfig.from_env(policy=policy)
        elif policy is not None:
            self.config = replace(
                config,
                policy=policy,
                allow_deterministic_fallback=policy.allow_deterministic_fallback,
                max_prediction_error=policy.max_prediction_error,
                blocked_anchors=policy.blocked_anchors,
            )
        else:
            self.config = config
        self._seq = 0

    @property
    def policy(self) -> VerificationPolicy:
        """Retorna a política de verificação efetiva aplicada por este cliente."""
        return self.config.policy

    def query_cognition(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: Optional[str] = None,
    ) -> CognitiveDecision:
        """Executa o worker cognitivo isolado em subprocesso sem credenciais nem sockets."""
        normalized_telemetry = {
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "active_connections": float(telemetry.get("active_connections", 0.0)),
            "memory_usage": float(telemetry.get("memory_usage", 0.0)),
        }
        payload = {
            "telemetry": normalized_telemetry,
            "external_goal": external_goal,
        }

        if not self.config.runtime_dir or not Path(self.config.runtime_dir).is_dir():
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError("Diretório `arkhe-runtime` não configurado para ponte cognitiva IPC.")

        # Ambiente estritamente limpo (sem credenciais de host, chaves ou URLs de banco)
        isolated_env = {
            "PYTHONPATH": str(self.config.runtime_dir),
            "ARKHE_BRIDGE_CPU_LIMIT_SECS": str(self.config.cpu_limit_secs),
            "PYTHONNOUSERSITE": "1",
        }

        try:
            proc = subprocess.run(
                [self.config.python_bin, "-s", "-m", self.config.worker_module],
                input=json.dumps(payload, sort_keys=True),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=self.config.wall_timeout_secs,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Falha ao executar bridge_worker IPC: {exc}") from exc

        if proc.returncode != 0:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                f"bridge_worker retornou código {proc.returncode}: {proc.stderr.strip()}"
            )

        try:
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                raise ValueError("resposta IPC não é objeto JSON")
            l4_gate = data.get("l4_gate")
            l4_gate_allowed = False
            if isinstance(l4_gate, Mapping) and l4_gate.get("allowed") is True:
                l4_gate_allowed = True
            return CognitiveDecision(
                anchor=str(data["anchor"]),
                action=str(data["action"]),
                saturation=float(data["saturation"]),
                goal=str(data["goal"]),
                prediction_error=float(data["prediction_error"]),
                horizon=int(data["horizon"]),
                env_keys_seen=tuple(str(k) for k in data.get("env_keys_seen", [])),
                fallback_used=False,
                l4_gate_allowed=l4_gate_allowed,
            )
        except Exception as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Resposta IPC inválida do bridge_worker: {exc}") from exc

    def verify_and_gate(
        self,
        *,
        checkpoint_digest: str,
        profile: MetacognitiveProfile,
        constraint_outcomes: Mapping[str, VerificationOutcome],
        evidence_bundle: Mapping[str, Any],
        rollback_coordinator: Optional[CheckpointCoordinator] = None,
        checkpoint_id: Optional[str] = None,
        telemetry: Optional[Mapping[str, float]] = None,
        external_goal: Optional[str] = None,
    ) -> GateVerificationResult:
        """Executa o portão fail-closed: perfil + restrições + `arkhe_ann_py` + `bridge_worker`."""
        def _fail(reason: str) -> None:
            if rollback_coordinator is not None and checkpoint_id:
                try:
                    rollback_coordinator.rollback(checkpoint_id)
                except Exception as rollback_exc:
                    raise GovernanceLeaseError(
                        f"{reason} (falha ao delegar rollback para '{checkpoint_id}': {rollback_exc})"
                    ) from rollback_exc
            raise GovernanceLeaseError(reason)

        if (
            profile.metacognitive_accuracy != VerificationOutcome.PASS
            or profile.error_recovery != VerificationOutcome.PASS
        ):
            _fail(
                f"Perfil metacognitivo rejeitado: accuracy={profile.metacognitive_accuracy.value}, "
                f"recovery={profile.error_recovery.value}"
            )

        if not isinstance(constraint_outcomes, Mapping) or not constraint_outcomes:
            _fail(
                "Mapa constraint_outcomes vazio ou inválido rejeitado em modo fail-closed."
            )

        for cname, outcome in constraint_outcomes.items():
            if not isinstance(outcome, VerificationOutcome) or outcome != VerificationOutcome.PASS:
                outcome_repr = (
                    outcome.value
                    if isinstance(outcome, VerificationOutcome)
                    else repr(outcome)
                )
                _fail(f"Restrição teleológica rejeitada: {cname}={outcome_repr}")

        if self.config.policy.is_production and _is_non_production_evidence_bundle(evidence_bundle):
            _fail(
                "Pacote de evidências marcado como não produtivo rejeitado pela política estrita."
            )

        try:
            verified = verify_rsi_evidence(evidence_bundle)
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        try:
            decision = self.query_cognition(
                telemetry
                or {
                    "cpu_usage": 20.0,
                    "network_latency": 10.0,
                    "active_connections": 1.0,
                    "memory_usage": 25.0,
                },
                external_goal=external_goal or f"verify:{self.config.runtime_id}",
            )
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        if decision.fallback_used and not self.config.policy.allow_deterministic_fallback:
            _fail(
                "Decisão cognitiva degradada por fallback rejeitada pela política "
                "(allow_deterministic_fallback=False)."
            )

        if not decision.l4_gate_allowed:
            _fail("Portão L4 da ponte cognitiva rejeitou ou interrompeu a decisão.")

        if decision.anchor in self.config.blocked_anchors:
            _fail(f"Âncora cognitiva bloqueada pelo portão de governança: {decision.anchor}")

        if decision.action in self.config.blocked_actions:
            _fail(f"Ação cognitiva bloqueada pelo portão de governança: {decision.action}")

        if not self.config.policy.is_action_allowed(decision.action):
            _fail(
                f"Ação cognitiva fora de allowed_cognitive_actions: {decision.action} "
                f"(permitidas: {', '.join(self.config.policy.allowed_cognitive_actions)})"
            )

        max_error = self.config.policy.max_prediction_error
        if not math.isfinite(max_error) or max_error < 0.0:
            _fail(f"Limite max_prediction_error inválido: {max_error}")

        if (
            not math.isfinite(decision.prediction_error)
            or decision.prediction_error < 0.0
            or decision.prediction_error > max_error
        ):
            _fail(
                f"Erro de predição cognitiva fora dos limites seguros: "
                f"prediction_error={decision.prediction_error}, "
                f"max_prediction_error={max_error}"
            )

        self._seq += 1
        lease_id = f"gate-{self.config.runtime_id}-{self._seq}"
        policy_digest = self.config.policy.digest()
        ledger_entry_hash = blake3_hex(
            canonical_json_bytes(
                {
                    "accumulator_hash": verified["accumulator_hash"],
                    "action": decision.action,
                    "anchor": decision.anchor,
                    "checkpoint_digest": checkpoint_digest,
                    "lease_id": lease_id,
                    "policy_digest": policy_digest,
                    "runtime_id": self.config.runtime_id,
                }
            )
        )
        return GateVerificationResult(
            allowed=True,
            checkpoint_digest=checkpoint_digest,
            accumulator_hash=verified["accumulator_hash"],
            winding_index=verified["winding_index"],
            cognitive_decision=decision,
            lease_id=lease_id,
            ledger_entry_hash=ledger_entry_hash,
            policy_digest=policy_digest,
        )
