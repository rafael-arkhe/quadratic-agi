from collections.abc import Mapping
from dataclasses import dataclass
import hmac
import threading
from types import MappingProxyType
from typing import Any, Dict, Optional

from ..core.registry import Registry
from ..core.state_store import (
    StateSnapshot,
    StateStore,
    compute_state_digest,
    freeze_canonical,
    thaw_canonical,
)


class RollbackVerificationError(RuntimeError):
    """Raised when post-swap StateStore digest verification fails."""


def _freeze_value(value: Any) -> Any:
    """Recursively validates string keys and freezes mappings/sequences."""
    return freeze_canonical(value)


def _thaw_value(value: Any) -> Any:
    """Recursively validates string keys and thaws mappings/sequences."""
    return thaw_canonical(value)


def _compute_digest(state_id: str, layer_states: Mapping[str, Any]) -> str:
    """Computes a deterministic SHA-256 hex digest over canonical JSON with string keys."""
    return compute_state_digest(state_id, layer_states)


@dataclass(frozen=True)
class Checkpoint:
    """Represents an immutable, hash-verified saved state across different layers."""

    state_id: str
    layer_states: Mapping[str, Any]
    digest: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.state_id, str):
            raise TypeError(
                f"Checkpoint state_id must be str, got {type(self.state_id).__name__}."
            )
        if not isinstance(self.layer_states, Mapping):
            raise TypeError("Checkpoint layer_states must be a mapping.")
        expected_digest = _compute_digest(self.state_id, self.layer_states)
        frozen_states = _freeze_value(self.layer_states)
        object.__setattr__(self, "layer_states", frozen_states)
        if not self.digest:
            object.__setattr__(self, "digest", expected_digest)

    def verify(self) -> bool:
        """Verifies that the stored SHA-256 digest matches state_id and layer_states."""
        if not isinstance(self.digest, str) or len(self.digest) != 64:
            return False
        try:
            expected_digest = _compute_digest(self.state_id, self.layer_states)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(self.digest, expected_digest)


class RollbackManager:
    """
    Manages state reversal (checkpoints) via copy-on-write StateStore atomic
    pointer swaps to ensure consistent, split-brain-free recovery across all
    cognitive layers when an interrupt or veto occurs.
    """

    def __init__(
        self,
        state_store: Optional[StateStore] = None,
        registry: Optional[Registry] = None,
        max_checkpoints: int = 128,
    ):
        if state_store is not None and not isinstance(state_store, StateStore):
            raise TypeError("state_store must be a StateStore instance.")
        if registry is not None and not isinstance(registry, Registry):
            raise TypeError("registry must be a Registry instance.")
        if (
            state_store is not None
            and registry is not None
            and registry.state_store is not state_store
        ):
            raise ValueError("registry.state_store must match state_store.")
        if (
            isinstance(max_checkpoints, bool)
            or not isinstance(max_checkpoints, int)
            or max_checkpoints < 1
        ):
            raise ValueError("max_checkpoints must be a positive integer.")

        resolved_store = (
            state_store
            if state_store is not None
            else (
                registry.state_store
                if registry is not None
                else StateStore(max_history=max_checkpoints)
            )
        )

        object.__setattr__(self, "_lock", threading.RLock())
        object.__setattr__(self, "_state_store", resolved_store)
        object.__setattr__(self, "_registry", registry)
        object.__setattr__(self, "_checkpoints", {})
        object.__setattr__(self, "_current_state_id", None)
        object.__setattr__(self, "_max_checkpoints", max_checkpoints)
        object.__setattr__(self, "_halted", False)
        object.__setattr__(self, "_halt_reason", None)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("RollbackManager is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("RollbackManager is immutable.")

    @property
    def state_store(self) -> StateStore:
        return self._state_store

    @property
    def registry(self) -> Optional[Registry]:
        return self._registry

    @property
    def checkpoints(self) -> Mapping[str, Checkpoint]:
        return MappingProxyType(self._checkpoints)

    @property
    def current_state_id(self) -> Optional[str]:
        with self._lock:
            return self._current_state_id

    @property
    def is_halted(self) -> bool:
        with self._lock:
            return self._halted

    @property
    def halt_reason(self) -> Optional[str]:
        with self._lock:
            return self._halt_reason

    def _latch_halt(self, reason: str) -> None:
        object.__setattr__(self, "_halted", True)
        if self._halt_reason is None:
            object.__setattr__(self, "_halt_reason", reason)

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> Checkpoint:
        """
        Saves an immutable, hash-verified checkpoint of all layers.
        Raises ValueError if state_id already exists.
        Raises TypeError if layer_states contains non-string keys or non-JSON-serializable values.
        """
        with self._lock:
            if state_id in self._checkpoints:
                raise ValueError(f"Checkpoint '{state_id}' already exists.")

            checkpoint = Checkpoint(state_id=state_id, layer_states=layer_states)
            self._checkpoints[state_id] = checkpoint
            object.__setattr__(self, "_current_state_id", state_id)
            return Checkpoint(
                state_id=checkpoint.state_id,
                layer_states=_thaw_value(checkpoint.layer_states),
                digest=checkpoint.digest,
            )

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Verifies the target checkpoint, validates every checkpointed layer is bound
        in StateStore (and Registry if attached), atomically swaps the active
        StateStore snapshot pointer under a lock, and verifies post-swap digest
        equality using hmac.compare_digest.

        Latches a persistent halt state and raises RollbackVerificationError if
        post-swap digest verification fails.
        """
        with self._lock:
            if state_id not in self._checkpoints:
                raise ValueError(f"Checkpoint '{state_id}' not found.")

            checkpoint = self._checkpoints[state_id]
            if checkpoint.state_id != state_id or not checkpoint.verify():
                raise ValueError(
                    f"Checkpoint '{state_id}' failed integrity verification."
                )

            if self._registry is not None:
                self._registry.validate_layers(checkpoint.layer_states.keys())

            for layer_name in checkpoint.layer_states.keys():
                if not self._state_store.is_bound(layer_name):
                    raise KeyError(
                        f"Layer '{layer_name}' is not bound in StateStore."
                    )

            target_snapshot = StateSnapshot(
                state_id=checkpoint.state_id,
                layer_states=checkpoint.layer_states,
                digest=checkpoint.digest,
            )

            self._state_store.swap_active(target_snapshot, require_bound=True)

            active_snapshot = self._state_store.active_snapshot
            if (
                active_snapshot is None
                or not active_snapshot.verify()
                or not hmac.compare_digest(active_snapshot.digest, checkpoint.digest)
            ):
                reason = (
                    f"Post-swap digest verification failed for checkpoint '{state_id}': "
                    f"expected {checkpoint.digest}, got "
                    f"{active_snapshot.digest if active_snapshot is not None else None}."
                )
                self._latch_halt(reason)
                raise RollbackVerificationError(reason)

            object.__setattr__(self, "_current_state_id", state_id)
            return Checkpoint(
                state_id=checkpoint.state_id,
                layer_states=_thaw_value(checkpoint.layer_states),
                digest=checkpoint.digest,
            )
