import copy
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Optional, Tuple, Union

from ..core.registry import (
    Registry,
    RestorableLayer,
    RollbackCompensationError,
    RollbackVerificationError,
)


class RollbackTaintedError(RuntimeError):
    """Raised when RollbackManager is latched in a tainted fail-closed halt state."""


def _validate_json_keys(value: Any) -> None:
    """Recursively rejects non-string mapping keys to prevent canonical JSON key collisions."""
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(
                    f"Mapping keys must be strings for canonical JSON serialization, "
                    f"got {type(k).__name__}: {k!r}."
                )
            _validate_json_keys(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_keys(item)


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
    if not isinstance(state_id, str):
        raise TypeError(f"state_id must be a string, got {type(state_id).__name__}.")
    if not isinstance(layer_states, Mapping):
        raise TypeError("layer_states must be a mapping.")
    _validate_json_keys(layer_states)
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


RestoreHook = Callable[[Any], None]
CaptureHook = Callable[[], Any]
RestoreHookSpec = Union[RestoreHook, Tuple[RestoreHook, CaptureHook]]


class RollbackManager:
    """
    Manages state reversal (checkpoints) to ensure verified, consistent
    recovery across all cognitive layers when an interrupt occurs.
    """

    __slots__ = (
        "_checkpoints",
        "_current_state_id",
        "_registry",
        "_restore_hooks",
        "_capture_hooks",
        "_tainted",
        "_taint_reason",
    )

    def __init__(
        self,
        restore_hooks: Optional[Mapping[str, RestoreHookSpec]] = None,
        capture_hooks: Optional[Mapping[str, CaptureHook]] = None,
        registry: Optional[Registry] = None,
    ):
        self._checkpoints: Dict[str, Checkpoint] = {}
        self._current_state_id: Optional[str] = None
        self._registry: Optional[Registry] = registry
        self._restore_hooks: Dict[str, RestoreHook] = {}
        self._capture_hooks: Dict[str, CaptureHook] = {}
        self._tainted: bool = False
        self._taint_reason: Optional[str] = None

        capture_map = dict(capture_hooks) if capture_hooks is not None else {}
        if restore_hooks:
            for layer_name, spec in restore_hooks.items():
                if isinstance(spec, tuple) and len(spec) == 2:
                    restore_cb, capture_cb = spec
                    if layer_name in capture_map:
                        raise ValueError(
                            f"Capture hook for layer '{layer_name}' specified twice."
                        )
                    self.register_restore_hook(layer_name, restore_cb, capture_cb)
                else:
                    if layer_name not in capture_map:
                        raise ValueError(
                            f"Restore hook for layer '{layer_name}' requires a matching capture hook."
                        )
                    self.register_restore_hook(
                        layer_name, spec, capture_map.pop(layer_name)
                    )

        if capture_map:
            extra = ", ".join(sorted(capture_map.keys()))
            raise ValueError(
                f"Capture hooks provided without matching restore hooks: {extra}."
            )

    @property
    def checkpoints(self) -> Mapping[str, Checkpoint]:
        return MappingProxyType(self._checkpoints)

    @property
    def current_state_id(self) -> Optional[str]:
        return self._current_state_id

    @property
    def registry(self) -> Optional[Registry]:
        return self._registry

    @property
    def restore_hooks(self) -> Mapping[str, RestoreHook]:
        return MappingProxyType(self._restore_hooks)

    @property
    def capture_hooks(self) -> Mapping[str, CaptureHook]:
        return MappingProxyType(self._capture_hooks)

    @property
    def is_tainted(self) -> bool:
        return self._tainted

    @property
    def taint_reason(self) -> Optional[str]:
        return self._taint_reason

    def _latch_taint(self, reason: str) -> None:
        self._tainted = True
        self._taint_reason = reason

    def reset_taint(self, reason: str = "operator reset") -> None:
        """Explicitly clears the tainted halt latch after operator intervention."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Operator reset reason must be a non-empty string.")
        self._tainted = False
        self._taint_reason = None

    def register_restore_hook(
        self,
        layer_name: str,
        callback: RestoreHook,
        capture_callback: CaptureHook,
    ) -> None:
        """
        Registers a restore and capture callback pair for a specific layer.
        The restore callback receives a deep copy of the layer's saved state on rollback,
        and the capture callback returns the layer's current live state for pre-rollback
        snapshots and post-restore digest verification.
        """
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        if not callable(capture_callback):
            raise TypeError(f"Capture hook for layer '{layer_name}' must be callable.")
        self._restore_hooks[layer_name] = callback
        self._capture_hooks[layer_name] = capture_callback

    def save_checkpoint(self, state_id: str, layer_states: Dict[str, Any]) -> None:
        """
        Saves an immutable, hash-verified checkpoint of all layers.
        Raises RollbackTaintedError if the manager is latched in a tainted state.
        Raises ValueError if state_id already exists.
        Raises TypeError if layer_states contains non-JSON-serializable values or non-string keys.
        """
        if self._tainted:
            raise RollbackTaintedError(
                f"Cannot save checkpoint while RollbackManager is tainted: {self._taint_reason}"
            )
        if state_id in self._checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' already exists.")

        checkpoint = Checkpoint(state_id=state_id, layer_states=layer_states)
        self._checkpoints[state_id] = checkpoint
        self._current_state_id = state_id

    @staticmethod
    def _compensate_handlers(
        mutated: list[tuple[str, RestoreHook, CaptureHook, Any]],
    ) -> list[str]:
        errors: list[str] = []
        for label, restore_fn, capture_fn, pre_state in reversed(mutated):
            try:
                restore_fn(_thaw_value(pre_state))
                restored_pre = _thaw_value(capture_fn())
                if restored_pre != pre_state:
                    errors.append(
                        f"{label} did not match pre-rollback snapshot after compensation"
                    )
            except Exception as comp_exc:
                errors.append(f"{label}: {comp_exc}")
        return errors

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Executes a four-phase verified rollback for the given state_id:
        0. Pre-checks: reject if tainted, missing/corrupt checkpoint, or any checkpointed
           layer lacks a RestorableLayer plugin in Registry or a restore/capture hook pair.
        1. Pre-rollback capture of live state for every target handler.
        2. Apply target state to every handler; on failure, compensate mutated handlers in
           reverse order (latching taint if compensation fails).
        3. Post-restore verification: re-capture live state from every restored layer,
           compute canonical SHA-256 digest, and verify against checkpoint.digest with
           hmac.compare_digest (latching taint on mismatch).
        4. Commit current_state_id and return an isolated immutable Checkpoint copy.
        """
        if self._tainted:
            raise RollbackTaintedError(
                f"RollbackManager is tainted and halted: {self._taint_reason}"
            )

        if state_id not in self._checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' not found.")

        checkpoint = self._checkpoints[state_id]
        if checkpoint.state_id != state_id or not checkpoint.verify():
            raise ValueError(
                f"Checkpoint '{state_id}' failed integrity verification."
            )

        restorable_states = _thaw_value(checkpoint.layer_states)

        # Phase 0: Verify complete layer coverage before mutating any state.
        # Each entry: (layer_name, label, restore_fn, capture_fn, target_state)
        plan: list[tuple[str, str, RestoreHook, CaptureHook, Any]] = []
        for layer_name, target_state in restorable_states.items():
            covered = False
            if self._registry is not None and self._registry.has_plugin(layer_name):
                plugin = self._registry.resolve(layer_name)
                if not isinstance(plugin, RestorableLayer):
                    raise TypeError(
                        f"Plugin '{layer_name}' does not implement RestorableLayer."
                    )
                plan.append(
                    (
                        layer_name,
                        f"registry:{layer_name}",
                        plugin.restore_state,
                        plugin.capture_state,
                        target_state,
                    )
                )
                covered = True

            if layer_name in self._restore_hooks:
                capture_hook = self._capture_hooks.get(layer_name)
                if capture_hook is None:
                    raise KeyError(
                        f"Layer '{layer_name}' is missing a capture hook."
                    )
                plan.append(
                    (
                        layer_name,
                        f"hook:{layer_name}",
                        self._restore_hooks[layer_name],
                        capture_hook,
                        target_state,
                    )
                )
                covered = True

            if not covered:
                raise KeyError(
                    f"Layer '{layer_name}' has no registered Registry plugin or restore/capture hook."
                )

        # Phase 1: Capture pre-rollback live states for all target handlers.
        snapshots: list[tuple[str, str, RestoreHook, CaptureHook, Any, Any]] = []
        for layer_name, label, restore_fn, capture_fn, target_state in plan:
            pre_state = _thaw_value(capture_fn())
            snapshots.append(
                (layer_name, label, restore_fn, capture_fn, target_state, pre_state)
            )

        # Phase 2: Apply target states with compensating restores on failure.
        mutated: list[tuple[str, RestoreHook, CaptureHook, Any]] = []
        for _, label, restore_fn, capture_fn, target_state, pre_state in snapshots:
            try:
                restore_fn(_thaw_value(target_state))
            except Exception as apply_exc:
                comp_errors = self._compensate_handlers(mutated)
                if comp_errors:
                    reason = (
                        f"Compensating rollback failed after '{apply_exc}': "
                        f"{'; '.join(comp_errors)}"
                    )
                    self._latch_taint(reason)
                    raise RollbackCompensationError(reason) from apply_exc
                raise
            mutated.append((label, restore_fn, capture_fn, pre_state))

        # Phase 3: Post-restore live state capture and canonical digest verification.
        captured_live_states: Dict[str, Any] = {}
        try:
            for layer_name, label, _, capture_fn, _, _ in snapshots:
                live_state = _thaw_value(capture_fn())
                if (
                    layer_name in captured_live_states
                    and captured_live_states[layer_name] != live_state
                ):
                    raise RollbackVerificationError(
                        f"Post-restore live state diverged across handlers for layer '{layer_name}' ({label})."
                    )
                captured_live_states[layer_name] = live_state

            live_digest = _compute_digest(checkpoint.state_id, captured_live_states)
            if not hmac.compare_digest(live_digest, checkpoint.digest):
                raise RollbackVerificationError(
                    f"Post-restore digest mismatch for checkpoint '{state_id}': "
                    f"expected {checkpoint.digest}, got {live_digest}."
                )
        except Exception as verify_exc:
            comp_errors = self._compensate_handlers(mutated)
            reason = f"Post-restore verification failed for checkpoint '{state_id}': {verify_exc}"
            if comp_errors:
                reason = f"{reason} (compensation errors: {'; '.join(comp_errors)})"
            self._latch_taint(reason)
            if isinstance(verify_exc, RollbackVerificationError):
                raise RollbackVerificationError(reason) from verify_exc
            raise RollbackVerificationError(reason) from verify_exc

        # Phase 4: Commit updated state ID and return isolated immutable copy.
        self._current_state_id = state_id
        return Checkpoint(
            state_id=checkpoint.state_id,
            layer_states=_thaw_value(checkpoint.layer_states),
            digest=checkpoint.digest,
        )
