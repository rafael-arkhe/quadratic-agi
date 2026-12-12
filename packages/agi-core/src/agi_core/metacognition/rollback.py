from collections.abc import Mapping
from dataclasses import dataclass
import hmac
import threading
from types import MappingProxyType
from typing import Any, Callable, Dict, Optional, Tuple, Union

from ..core.registry import (
    CaptureRestoreLayer,
    Registry,
    RestorableLayer,
    RollbackCompensationError,
    RollbackVerificationError,
)
from ..core.state_store import (
    StateSnapshot,
    StateStore,
    compute_state_digest,
    freeze_canonical,
    thaw_canonical,
)


class RollbackTaintedError(RuntimeError):
    """Raised when RollbackManager is latched in a tainted fail-closed halt state."""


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


RestoreHook = Callable[[Any], None]
CaptureHook = Callable[[], Any]
RestoreHookSpec = Union[RestoreHook, Tuple[RestoreHook, CaptureHook]]


class RollbackManager:
    """
    Manages state reversal (checkpoints) via copy-on-write StateStore atomic
    pointer swaps and/or four-phase verified imperative restore/capture hooks
    with persistent fail-closed taint latching.
    """

    __slots__ = (
        "_lock",
        "_state_store",
        "_registry",
        "_checkpoints",
        "_current_state_id",
        "_max_checkpoints",
        "_restore_hooks",
        "_capture_hooks",
        "_tainted",
        "_taint_reason",
    )

    def __init__(
        self,
        state_store: Optional[StateStore] = None,
        registry: Optional[Registry] = None,
        max_checkpoints: int = 128,
        restore_hooks: Optional[Mapping[str, RestoreHookSpec]] = None,
        capture_hooks: Optional[Mapping[str, CaptureHook]] = None,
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
        object.__setattr__(self, "_restore_hooks", {})
        object.__setattr__(self, "_capture_hooks", {})
        object.__setattr__(self, "_tainted", False)
        object.__setattr__(self, "_taint_reason", None)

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
    def restore_hooks(self) -> Mapping[str, RestoreHook]:
        return MappingProxyType(self._restore_hooks)

    @property
    def capture_hooks(self) -> Mapping[str, CaptureHook]:
        return MappingProxyType(self._capture_hooks)

    @property
    def is_tainted(self) -> bool:
        with self._lock:
            return self._tainted

    @property
    def taint_reason(self) -> Optional[str]:
        with self._lock:
            return self._taint_reason

    @property
    def is_halted(self) -> bool:
        with self._lock:
            return self._tainted

    @property
    def halt_reason(self) -> Optional[str]:
        with self._lock:
            return self._taint_reason

    def _latch_taint(self, reason: str) -> None:
        object.__setattr__(self, "_tainted", True)
        if self._taint_reason is None:
            object.__setattr__(self, "_taint_reason", reason)

    def _latch_halt(self, reason: str) -> None:
        self._latch_taint(reason)

    def reset_taint(self, reason: str = "operator reset") -> None:
        """Explicitly clears the tainted halt latch after operator intervention."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Operator reset reason must be a non-empty string.")
        with self._lock:
            object.__setattr__(self, "_tainted", False)
            object.__setattr__(self, "_taint_reason", None)

    def register_restore_hook(
        self,
        layer_name: str,
        callback: RestoreHook,
        capture_callback: CaptureHook,
    ) -> None:
        """
        Registers a restore and capture callback pair for a specific layer.
        The restore callback receives a thawed copy of the layer's saved state on
        rollback, and the capture callback returns the layer's current live state
        for pre-rollback snapshots and post-restore digest verification.
        """
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        if not callable(capture_callback):
            raise TypeError(f"Capture hook for layer '{layer_name}' must be callable.")
        with self._lock:
            self._restore_hooks[layer_name] = callback
            self._capture_hooks[layer_name] = capture_callback

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> Checkpoint:
        """
        Saves an immutable, hash-verified checkpoint of all layers.
        Raises RollbackTaintedError if the manager is latched in a tainted state.
        Raises ValueError if state_id already exists.
        Raises TypeError if layer_states contains non-string keys or non-JSON-serializable values.
        """
        with self._lock:
            if self._tainted:
                raise RollbackTaintedError(
                    f"Cannot save checkpoint while RollbackManager is tainted: {self._taint_reason}"
                )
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
        Verifies the target checkpoint and executes atomic/verified rollback:
        - Rejects immediately with RollbackTaintedError if latched in a tainted/halted state.
        - Validates complete layer coverage across StateStore bindings, Registry plugins,
          and registered (restore, capture) hook pairs before mutating any state.
        - For StateStore-backed layers, atomically swaps the active snapshot pointer and
          verifies post-swap digest equality with hmac.compare_digest.
        - For imperative CaptureRestoreLayer plugins and restore/capture hooks, executes
          four-phase capture -> apply (with reverse-order compensation on failure) ->
          post-restore re-capture and canonical digest verification.
        - Latches a persistent taint/halt state on compensation failure or verification
          mismatch.
        """
        with self._lock:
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
            store_layers: Dict[str, Any] = {}
            imperative_plan: list[tuple[str, str, RestoreHook, CaptureHook, Any]] = []
            for layer_name, target_state in restorable_states.items():
                covered = False
                if self._registry is not None and self._registry.has_plugin(layer_name):
                    plugin = self._registry.resolve(layer_name)
                    if isinstance(plugin, RestorableLayer):
                        if not self._state_store.is_bound(layer_name):
                            raise KeyError(
                                f"Layer '{layer_name}' is not bound in Registry StateStore."
                            )
                        store_layers[layer_name] = target_state
                        covered = True
                    elif isinstance(plugin, CaptureRestoreLayer):
                        imperative_plan.append(
                            (
                                layer_name,
                                f"registry:{layer_name}",
                                plugin.restore_state,
                                plugin.capture_state,
                                target_state,
                            )
                        )
                        covered = True
                    else:
                        raise TypeError(
                            f"Plugin '{layer_name}' does not implement RestorableLayer."
                        )
                elif self._state_store.is_bound(layer_name):
                    store_layers[layer_name] = target_state
                    covered = True

                if layer_name in self._restore_hooks:
                    capture_hook = self._capture_hooks.get(layer_name)
                    if capture_hook is None:
                        raise KeyError(
                            f"Layer '{layer_name}' is missing a capture hook."
                        )
                    imperative_plan.append(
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
                        f"Layer '{layer_name}' is not bound in StateStore and has no "
                        "registered Registry plugin or restore/capture hook."
                    )

            # Fast atomic path when all layers are backed purely by StateStore.
            if not imperative_plan:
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
                    or not hmac.compare_digest(
                        active_snapshot.digest, checkpoint.digest
                    )
                ):
                    reason = (
                        f"Post-swap digest verification failed for checkpoint '{state_id}': "
                        f"expected {checkpoint.digest}, got "
                        f"{active_snapshot.digest if active_snapshot is not None else None}."
                    )
                    self._latch_taint(reason)
                    raise RollbackVerificationError(reason)

                object.__setattr__(self, "_current_state_id", state_id)
                return Checkpoint(
                    state_id=checkpoint.state_id,
                    layer_states=_thaw_value(checkpoint.layer_states),
                    digest=checkpoint.digest,
                )

            # Four-phase verified rollback for imperative plugins / hooks (and any mixed store layers).
            prev_snapshot = self._state_store.active_snapshot if store_layers else None

            # Phase 1: Capture pre-rollback live states for all imperative handlers.
            snapshots: list[tuple[str, str, RestoreHook, CaptureHook, Any, Any]] = []
            for layer_name, label, restore_fn, capture_fn, target_state in imperative_plan:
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

            if store_layers:
                try:
                    store_snapshot = StateSnapshot(
                        state_id=checkpoint.state_id,
                        layer_states=store_layers,
                    )
                    self._state_store.swap_active(store_snapshot, require_bound=True)
                except Exception as swap_exc:
                    comp_errors = self._compensate_handlers(mutated)
                    if comp_errors:
                        reason = (
                            f"Compensating rollback failed after '{swap_exc}': "
                            f"{'; '.join(comp_errors)}"
                        )
                        self._latch_taint(reason)
                        raise RollbackCompensationError(reason) from swap_exc
                    raise

            # Phase 3: Post-restore live state capture and canonical digest verification.
            captured_live_states: Dict[str, Any] = {}
            try:
                if store_layers:
                    active_snapshot = self._state_store.active_snapshot
                    if active_snapshot is None or not active_snapshot.verify():
                        raise RollbackVerificationError(
                            f"Post-swap StateStore snapshot invalid for checkpoint '{state_id}'."
                        )
                    for layer_name in store_layers:
                        captured_live_states[layer_name] = _thaw_value(
                            active_snapshot.layer_states[layer_name]
                        )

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
                if store_layers and prev_snapshot is not None:
                    try:
                        self._state_store.swap_active(prev_snapshot, require_bound=True)
                    except Exception as store_comp_exc:
                        comp_errors.append(f"state_store: {store_comp_exc}")
                reason = f"Post-restore verification failed for checkpoint '{state_id}': {verify_exc}"
                if comp_errors:
                    reason = f"{reason} (compensation errors: {'; '.join(comp_errors)})"
                self._latch_taint(reason)
                raise RollbackVerificationError(reason) from verify_exc

            # Phase 4: Commit updated state ID and return isolated immutable copy.
            object.__setattr__(self, "_current_state_id", state_id)
            return Checkpoint(
                state_id=checkpoint.state_id,
                layer_states=_thaw_value(checkpoint.layer_states),
                digest=checkpoint.digest,
            )
