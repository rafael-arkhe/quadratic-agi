"""Governança RSI local via `arkhe_ann_py` e ponte IPC cognitiva do `arkhe-chain`.

Substitui a dependência arquivada `agi-core` por:
- Verificação criptográfica de pacotes RSI via `arkhe_ann_py.verify_rsi_evidence_bundle`.
- Consulta read-only isolada ao contrato IPC JSON stdin/stdout de
  `arkhe_runtime.bridge_worker` (sem sockets de rede nem credenciais de host).
- Gerenciamento determinístico de checkpoints e rollback em memória.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Mapping, Optional, Sequence

import blake3

try:
    import arkhe_ann_py  # type: ignore[import-not-found]

    HAS_ARKHE_ANN_PY = True
except ImportError:  # pragma: no cover - ambiente sem extensão PyO3 compilada
    arkhe_ann_py = None
    HAS_ARKHE_ANN_PY = False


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


@dataclass
class Checkpoint:
    """Snapshot imutável e verificável do estado de camadas registradas."""

    checkpoint_id: str
    layer_states: Dict[str, Any]
    digest: str

    def verify(self) -> bool:
        expected = blake3_hex(
            canonical_json_bytes(
                {
                    "checkpoint_id": self.checkpoint_id,
                    "layer_states": self.layer_states,
                }
            )
        )
        return self.digest == expected


class StateStore:
    """Armazenamento em memória de estados por camada para rollback O(1)."""

    def __init__(self) -> None:
        self._layers: Dict[str, Any] = {}
        self.active_snapshot: Optional[str] = None

    def is_bound(self, layer_name: str) -> bool:
        return layer_name in self._layers

    def bind_layer(self, layer_name: str, initial_state: Any = None) -> None:
        self._layers[layer_name] = copy.deepcopy(initial_state)

    def set_layer_state(self, layer_name: str, state: Any) -> None:
        self._layers[layer_name] = copy.deepcopy(state)

    def get_layer_state(self, layer_name: str) -> Any:
        return copy.deepcopy(self._layers.get(layer_name))


class RollbackManager:
    """Gerenciador de checkpoints verificados por BLAKE3 e rollback determinístico."""

    def __init__(self) -> None:
        self.state_store = StateStore()
        self.checkpoints: Dict[str, Checkpoint] = {}
        self.current_state_id: Optional[str] = None

    def save_checkpoint(self, checkpoint_id: str, layer_states: Mapping[str, Any]) -> Checkpoint:
        copied = copy.deepcopy(dict(layer_states))
        digest = blake3_hex(
            canonical_json_bytes(
                {
                    "checkpoint_id": checkpoint_id,
                    "layer_states": copied,
                }
            )
        )
        cp = Checkpoint(checkpoint_id=checkpoint_id, layer_states=copied, digest=digest)
        self.checkpoints[checkpoint_id] = cp
        self.current_state_id = checkpoint_id
        for lname, lstate in copied.items():
            self.state_store.set_layer_state(lname, lstate)
        self.state_store.active_snapshot = checkpoint_id
        return cp

    def rollback(self, checkpoint_id: str) -> Checkpoint:
        if checkpoint_id not in self.checkpoints:
            raise GovernanceError(f"Checkpoint desconhecido para rollback: {checkpoint_id}")
        cp = self.checkpoints[checkpoint_id]
        if not cp.verify():
            raise GovernanceError(f"Checkpoint corrompido: {checkpoint_id}")
        for lname, lstate in cp.layer_states.items():
            self.state_store.set_layer_state(lname, lstate)
        self.current_state_id = checkpoint_id
        self.state_store.active_snapshot = checkpoint_id
        return cp


@dataclass(frozen=True)
class CognitionBridgeConfig:
    """Configuração do cliente IPC JSON stdin/stdout para `arkhe_runtime.bridge_worker`."""

    runtime_id: str = "quadratic-agi"
    python_bin: str = sys.executable
    runtime_dir: Optional[str] = None
    worker_module: str = "arkhe_runtime.bridge_worker"
    wall_timeout_secs: float = 5.0
    cpu_limit_secs: int = 2
    allow_deterministic_fallback: bool = False
    max_prediction_error: float = 0.5
    blocked_anchors: tuple[str, ...] = ("CRITICAL_STRESS",)
    blocked_actions: tuple[str, ...] = (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )

    @classmethod
    def from_env(cls, runtime_id: str = "quadratic-agi") -> "CognitionBridgeConfig":
        runtime_dir = os.environ.get("ARKHE_RUNTIME_DIR") or None
        raw_allow_fallback = os.environ.get("ARKHE_BRIDGE_ALLOW_FALLBACK", "").strip().lower()
        allow_fallback = raw_allow_fallback in {"1", "true", "yes", "on"}
        max_prediction_error = float(
            os.environ.get("ARKHE_BRIDGE_MAX_PREDICTION_ERROR") or "0.5"
        )
        return cls(
            runtime_id=runtime_id,
            python_bin=os.environ.get("ARKHE_PYTHON_BIN", sys.executable),
            runtime_dir=runtime_dir,
            wall_timeout_secs=float(os.environ.get("ARKHE_BRIDGE_TIMEOUT_SECS", "5.0")),
            cpu_limit_secs=max(1, int(os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2"))),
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


def verify_governance_registry(
    snapshot: Any,
    *,
    previous_registry: Any = None,
) -> Any:
    """Verifica um snapshot assinado de `GovernanceRegistry` via `arkhe_ann_py`.

    Valida o quórum humano Ed25519 sobre o hash CBOR canônico e, quando
    `previous_registry` é fornecido, exige progressão estritamente monotônica de época.
    """
    if not HAS_ARKHE_ANN_PY or arkhe_ann_py is None:
        raise GovernanceError(
            "Extensão PyO3 `arkhe_ann_py` indisponível; compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py`."
        )
    if isinstance(snapshot, arkhe_ann_py.GovernanceRegistry):
        if previous_registry is None:
            return snapshot
        snapshot_json = snapshot.to_json()
    elif isinstance(snapshot, str):
        snapshot_json = snapshot
    elif isinstance(snapshot, Mapping):
        snapshot_json = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    else:
        raise GovernanceLeaseError(
            "Snapshot de `GovernanceRegistry` inválido: esperado GovernanceRegistry, JSON ou Mapping."
        )

    try:
        return arkhe_ann_py.verify_governance_registry_json(snapshot_json, previous_registry)
    except Exception as exc:
        raise GovernanceLeaseError(
            f"Verificação do registro de governança falhou em arkhe_ann_py: {exc}"
        ) from exc


def verify_rsi_evidence(
    bundle: Mapping[str, Any] | str,
    *,
    registry: Any,
    bounds: Any = None,
) -> Dict[str, Any]:
    """Verifica um pacote RSI via `arkhe_ann_py` ancorado a um `GovernanceRegistry` assinado.

    Falha de forma fechada caso `arkhe_ann_py` não esteja disponível, o registro
    esteja ausente/inválido ou a chave BIP-340 de telemetria não esteja ativa no registro.
    """
    if not HAS_ARKHE_ANN_PY or arkhe_ann_py is None:
        raise GovernanceError(
            "Extensão PyO3 `arkhe_ann_py` indisponível; compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py`."
        )
    if registry is None:
        raise GovernanceLeaseError(
            "Snapshot assinado de `GovernanceRegistry` é obrigatório para verificação RSI."
        )
    verified_registry = verify_governance_registry(registry)
    bundle_json = (
        bundle
        if isinstance(bundle, str)
        else json.dumps(bundle, sort_keys=True, separators=(",", ":"))
    )
    try:
        if bounds is not None:
            state = arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(
                bundle_json, verified_registry, bounds
            )
        else:
            state = arkhe_ann_py.verify_rsi_evidence_bundle(bundle_json, verified_registry)
    except Exception as exc:
        raise GovernanceLeaseError(f"Verificação RSI falhou em arkhe_ann_py: {exc}") from exc

    return {
        "accumulator_hash": str(state.accumulator_hash_hex),
        "winding_index": int(state.winding_index),
        "invariant_roots_count": len(state.invariant_roots),
        "registry_epoch": int(verified_registry.epoch),
        "registry_hash": str(verified_registry.registry_hash_hex),
    }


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
        registry: Any = None,
    ) -> None:
        self.config = config or CognitionBridgeConfig.from_env()
        self._seq = 0
        self._active_registry: Any = None
        if registry is not None:
            self.activate_registry(registry)

    @property
    def active_registry(self) -> Any:
        return self._active_registry

    def activate_registry(self, snapshot: Any) -> Any:
        """Verifica e ativa um snapshot de `GovernanceRegistry` com época monotônica."""
        verified = verify_governance_registry(snapshot, previous_registry=self._active_registry)
        self._active_registry = verified
        return verified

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
            return CognitiveDecision(
                anchor=str(data["anchor"]),
                action=str(data["action"]),
                saturation=float(data["saturation"]),
                goal=str(data["goal"]),
                prediction_error=float(data["prediction_error"]),
                horizon=int(data["horizon"]),
                env_keys_seen=tuple(str(k) for k in data.get("env_keys_seen", [])),
                fallback_used=False,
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
        registry: Any = None,
        rollback_manager: Optional[RollbackManager] = None,
        checkpoint_id: Optional[str] = None,
        telemetry: Optional[Mapping[str, float]] = None,
        external_goal: Optional[str] = None,
    ) -> GateVerificationResult:
        """Executa o portão fail-closed: perfil + restrições + `GovernanceRegistry` + `arkhe_ann_py` + `bridge_worker`."""
        def _fail(reason: str) -> None:
            if rollback_manager is not None and checkpoint_id and checkpoint_id in rollback_manager.checkpoints:
                rollback_manager.rollback(checkpoint_id)
            raise GovernanceLeaseError(reason)

        if (
            profile.metacognitive_accuracy != VerificationOutcome.PASS
            or profile.error_recovery != VerificationOutcome.PASS
        ):
            _fail(
                f"Perfil metacognitivo rejeitado: accuracy={profile.metacognitive_accuracy.value}, "
                f"recovery={profile.error_recovery.value}"
            )

        for cname, outcome in constraint_outcomes.items():
            if outcome != VerificationOutcome.PASS:
                _fail(f"Restrição teleológica rejeitada: {cname}={outcome.value}")

        active_registry = registry if registry is not None else self._active_registry
        try:
            verified = verify_rsi_evidence(evidence_bundle, registry=active_registry)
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

        if decision.fallback_used and not self.config.allow_deterministic_fallback:
            _fail(
                "Decisão cognitiva degradada por fallback rejeitada com "
                "allow_deterministic_fallback=False."
            )

        if decision.anchor in self.config.blocked_anchors:
            _fail(f"Âncora cognitiva bloqueada pelo portão de governança: {decision.anchor}")

        if decision.action in self.config.blocked_actions:
            _fail(f"Ação cognitiva bloqueada pelo portão de governança: {decision.action}")

        if (
            not math.isfinite(self.config.max_prediction_error)
            or self.config.max_prediction_error < 0.0
        ):
            _fail(
                f"Limite max_prediction_error inválido: {self.config.max_prediction_error}"
            )

        if (
            not math.isfinite(decision.prediction_error)
            or decision.prediction_error < 0.0
            or decision.prediction_error > self.config.max_prediction_error
        ):
            _fail(
                f"Erro de predição cognitiva fora dos limites seguros: "
                f"prediction_error={decision.prediction_error}, "
                f"max_prediction_error={self.config.max_prediction_error}"
            )

        self._seq += 1
        lease_id = f"gate-{self.config.runtime_id}-{self._seq}"
        ledger_entry_hash = blake3_hex(
            canonical_json_bytes(
                {
                    "accumulator_hash": verified["accumulator_hash"],
                    "action": decision.action,
                    "anchor": decision.anchor,
                    "checkpoint_digest": checkpoint_digest,
                    "lease_id": lease_id,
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
        )
