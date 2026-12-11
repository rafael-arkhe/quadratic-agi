import copy
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Optional

from ..core.registry import Registry


def _freeze_value(value: Any) -> Any:
    """Recursively freezes mappings and sequences into immutable containers."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return value


def _thaw_value(value: Any) -> Any:
    """Recursively converts frozen mappings and sequences back to mutable containers."""
    if isinstance(value, Mapping):
        return {k: _thaw_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_value(item) for item in value]
    return copy.deepcopy(value)


def _compute_digest(state_id: str, layer_states: Mapping[str, Any]) -> str:
    """Computes a deterministic SHA-256 hex digest over canonical JSON."""
    payload = {
        "state_id": state_id,
        "layer_states": _thaw_value(layer_states),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    """Represents an immutable, hash-verified saved state across different layers."""

    state_id: str
    layer_states: Mapping[str, Any]
    digest: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.layer_states, Mapping):
            raise TypeError("Checkpoint layer_states must be a mapping.")
        expected_digest = _compute_digest(self.state_id, self.layer_states)
        frozen_states = _freeze_value(self.layer_states)
        object.__setattr__(self, "layer_states", frozen_states)
        if not self.digest:
            object.__setattr__(self, "digest", expected_digest)

    def verify(self) -> bool:
        """Verifies that the stored SHA-256 digest matches state_id and layer_states."""
        if not isinstance(self.digest, str):
            return False
        try:
            expected_digest = _compute_digest(self.state_id, self.layer_states)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(self.digest, expected_digest)


class RollbackManager:
    """
    Manages state reversal (checkpoints) to ensure consistent
    recovery across all cognitive layers when an interrupt occurs.
    """

    def __init__(
        self,
        restore_hooks: Optional[Dict[str, Callable[[Any], None]]] = None,
        registry: Optional[Registry] = None,
    ):
        self.checkpoints: Dict[str, Checkpoint] = {}
        self.current_state_id: Optional[str] = None
        self._registry: Optional[Registry] = registry
        self._restore_hooks: Dict[str, Callable[[Any], None]] = {}
        if restore_hooks:
            for layer_name, callback in restore_hooks.items():
                self.register_restore_hook(layer_name, callback)

    def register_restore_hook(
        self, layer_name: str, callback: Callable[[Any], None]
    ) -> None:
        """
        Registers a restore callback for a specific layer.
        The callback receives a deep copy of the layer's saved state on rollback.
        """
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        self._restore_hooks[layer_name] = callback

    def save_checkpoint(self, state_id: str, layer_states: Dict[str, Any]) -> None:
        """
        Saves an immutable, hash-verified checkpoint of all layers.
        Raises ValueError if state_id already exists.
        Raises TypeError if layer_states contains non-JSON-serializable values.
        """
        if state_id in self.checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' already exists.")

        checkpoint = Checkpoint(state_id=state_id, layer_states=layer_states)
        self.checkpoints[state_id] = checkpoint
        self.current_state_id = state_id

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Verifies and retrieves the checkpoint for the given state_id, applies
        restored state to any attached Registry and registered layer restore hooks,
        and returns an isolated immutable Checkpoint copy.
        Raises ValueError if the checkpoint is not found or fails integrity verification.
        """
        if state_id not in self.checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' not found.")

        checkpoint = self.checkpoints[state_id]
        if checkpoint.state_id != state_id or not checkpoint.verify():
            raise ValueError(
                f"Checkpoint '{state_id}' failed integrity verification."
            )

        restorable_states = _thaw_value(checkpoint.layer_states)

        if self._registry is not None:
            self._registry.restore_layers(copy.deepcopy(restorable_states))

        for layer_name, state in restorable_states.items():
            hook = self._restore_hooks.get(layer_name)
            if hook is not None:
                hook(copy.deepcopy(state))

        self.current_state_id = state_id
        return Checkpoint(
            state_id=checkpoint.state_id,
            layer_states=_thaw_value(checkpoint.layer_states),
            digest=checkpoint.digest,
        )
