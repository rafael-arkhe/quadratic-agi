import copy
import importlib.metadata
from collections.abc import Mapping
from typing import Any, Dict, Optional, Protocol, runtime_checkable

from .state_store import StateSnapshot, StateStore


def _clone_state(value: Any) -> Any:
    """Recursively clones state containers, converting read-only mappings to dicts."""
    if isinstance(value, Mapping):
        return {k: _clone_state(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clone_state(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_clone_state(v) for v in value)
    return copy.deepcopy(value)


class RollbackCompensationError(RuntimeError):
    """Raised when compensating rollback after a mid-restore failure fails."""


class RollbackVerificationError(RuntimeError):
    """Raised when post-restore live state fails verification against target state."""


@runtime_checkable
class RestorableLayer(Protocol):
    """Protocol for registered layer plugins backed by a copy-on-write StateStore."""

    @property
    def layer_name(self) -> str:
        """Canonical name of the layer inside the StateStore."""
        ...

    def bind_store(self, store: StateStore) -> None:
        """Binds the layer to a StateStore so reads observe the active snapshot."""
        ...

    def read_state(self) -> Any:
        """Reads the layer's active frozen state from the bound StateStore."""
        ...


@runtime_checkable
class CaptureRestoreLayer(Protocol):
    """Protocol for registered layer plugins that support imperative state capture and restoration."""

    def capture_state(self) -> Any:
        """Captures and returns the layer's current live state."""
        ...

    def restore_state(self, state: Any) -> None:
        """Restores the layer's live state from the given snapshot."""
        ...


class StateBackedLayer:
    """
    Concrete base class for cognitive layer plugins that read their active state
    from a shared copy-on-write StateStore.
    """

    def __init__(
        self,
        layer_name: str,
        store: Optional[StateStore] = None,
        initial_state: Any = None,
    ) -> None:
        if not isinstance(layer_name, str) or not layer_name.strip():
            raise ValueError("layer_name must be a non-empty string.")
        self._layer_name = layer_name
        self._store: Optional[StateStore] = None
        if store is not None:
            self.bind_store(store)
            if initial_state is not None:
                store.bind_layer(self._layer_name, initial_state=initial_state)

    @property
    def layer_name(self) -> str:
        return self._layer_name

    @property
    def state(self) -> Any:
        return self.read_state()

    def bind_store(self, store: StateStore) -> None:
        if not isinstance(store, StateStore):
            raise TypeError("store must be a StateStore instance.")
        store.bind_layer(self._layer_name)
        self._store = store

    def read_state(self) -> Any:
        if self._store is None:
            raise RuntimeError(
                f"Layer '{self._layer_name}' is not bound to a StateStore."
            )
        return self._store.get_layer_state(self._layer_name)


class Registry:
    """
    Registry for dynamic plugin discovery via entry_points and copy-on-write
    StateStore binding. Decouples the orchestrator from specific layer
    implementations while ensuring atomic state transitions.
    """

    def __init__(self, state_store: Optional[StateStore] = None):
        if state_store is not None and not isinstance(state_store, StateStore):
            raise TypeError("state_store must be a StateStore instance.")
        self._plugins: Dict[str, Any] = {}
        self._state_store: StateStore = (
            state_store if state_store is not None else StateStore()
        )

    @property
    def state_store(self) -> StateStore:
        return self._state_store

    def discover_plugins(self, group_name: str) -> None:
        """
        Discovers plugins registered under the given entry_point group name.
        """
        eps = importlib.metadata.entry_points()
        if hasattr(eps, "select"):
            group_eps = eps.select(group=group_name)
        else:
            group_eps = eps.get(group_name, [])

        for ep in group_eps:
            plugin_class = ep.load()
            self.register(ep.name, plugin_class)

    def register(self, name: str, plugin: Any) -> None:
        """
        Registers a specific plugin. If the plugin implements RestorableLayer,
        binds it to this registry's StateStore.
        """
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Plugin name must be a non-empty string.")
        if isinstance(plugin, RestorableLayer):
            if plugin.layer_name != name:
                raise ValueError(
                    f"Plugin layer_name '{plugin.layer_name}' does not match registered name '{name}'."
                )
            plugin.bind_store(self._state_store)
        self._plugins[name] = plugin

    def has_plugin(self, name: str) -> bool:
        """
        Returns True if a plugin with the given name is registered.
        """
        return name in self._plugins

    def resolve(self, name: str) -> Any:
        """
        Resolves and returns a registered plugin.
        """
        if name not in self._plugins:
            raise KeyError(f"Plugin '{name}' not found in registry.")
        return self._plugins[name]

    @staticmethod
    def _compensate(
        mutated: list[tuple[str, CaptureRestoreLayer, Any]],
        trigger_error: Exception,
    ) -> None:
        comp_errors: list[str] = []
        for layer_name, plugin, pre_state in reversed(mutated):
            try:
                plugin.restore_state(_clone_state(pre_state))
                restored_pre = _clone_state(plugin.capture_state())
                if restored_pre != pre_state:
                    comp_errors.append(
                        f"layer '{layer_name}' did not match pre-rollback snapshot after compensation"
                    )
            except Exception as comp_exc:
                comp_errors.append(f"layer '{layer_name}': {comp_exc}")
        if comp_errors:
            raise RollbackCompensationError(
                f"Compensating restore failed after '{trigger_error}': {'; '.join(comp_errors)}"
            ) from trigger_error

    @staticmethod
    def _compensate_best_effort(
        mutated: list[tuple[str, CaptureRestoreLayer, Any]],
    ) -> None:
        for _, plugin, pre_state in reversed(mutated):
            try:
                plugin.restore_state(_clone_state(pre_state))
            except Exception:
                pass

    def validate_layers(self, layer_names: Any) -> None:
        """
        Validates that every layer name is registered and implements either
        RestorableLayer (and is bound in StateStore) or CaptureRestoreLayer.
        """
        for layer_name in layer_names:
            plugin = self.resolve(layer_name)
            if isinstance(plugin, RestorableLayer):
                if not self._state_store.is_bound(layer_name):
                    raise KeyError(
                        f"Layer '{layer_name}' is not bound in Registry StateStore."
                    )
            elif isinstance(plugin, CaptureRestoreLayer):
                continue
            else:
                raise TypeError(
                    f"Plugin '{layer_name}' does not implement RestorableLayer."
                )

    def restore_layers(
        self,
        layer_states: Mapping[str, Any],
        *,
        state_id: str = "restore",
    ) -> Optional[StateSnapshot]:
        """
        Validates all target plugins and restores them:
        - StateStore-backed RestorableLayer plugins are updated via a single
          atomic StateStore snapshot pointer swap.
        - Imperative CaptureRestoreLayer plugins are restored in four phases
          (pre-capture, apply with reverse-order compensation, post-restore
          verification).
        Raises KeyError if a layer is missing/unbound or TypeError if a plugin
        does not implement a restorable protocol, without mutating any layer.
        """
        if not isinstance(layer_states, Mapping):
            raise TypeError("layer_states must be a mapping.")

        store_layers: Dict[str, Any] = {}
        imperative_targets: list[tuple[str, CaptureRestoreLayer, Any]] = []
        for layer_name, state in layer_states.items():
            plugin = self.resolve(layer_name)
            if isinstance(plugin, RestorableLayer):
                if not self._state_store.is_bound(layer_name):
                    raise KeyError(
                        f"Layer '{layer_name}' is not bound in Registry StateStore."
                    )
                store_layers[layer_name] = state
            elif isinstance(plugin, CaptureRestoreLayer):
                imperative_targets.append((layer_name, plugin, _clone_state(state)))
            else:
                raise TypeError(
                    f"Plugin '{layer_name}' does not implement RestorableLayer."
                )

        mutated: list[tuple[str, CaptureRestoreLayer, Any]] = []
        if imperative_targets:
            # Phase 1: Capture pre-rollback live state for all imperative target layers.
            snapshots: list[tuple[str, CaptureRestoreLayer, Any, Any]] = []
            for layer_name, plugin, state_copy in imperative_targets:
                pre_state = _clone_state(plugin.capture_state())
                snapshots.append((layer_name, plugin, state_copy, pre_state))

            # Phase 2: Apply target states with compensating rollback on failure.
            for layer_name, plugin, state_copy, pre_state in snapshots:
                try:
                    plugin.restore_state(_clone_state(state_copy))
                except Exception as apply_exc:
                    self._compensate(mutated, trigger_error=apply_exc)
                    raise
                mutated.append((layer_name, plugin, pre_state))

            # Phase 3: Post-restore live state verification.
            for layer_name, plugin, state_copy, _ in snapshots:
                try:
                    live_state = _clone_state(plugin.capture_state())
                except Exception as capture_exc:
                    self._compensate_best_effort(mutated)
                    raise RollbackVerificationError(
                        f"Post-restore capture failed for layer '{layer_name}': {capture_exc}"
                    ) from capture_exc
                if live_state != state_copy:
                    self._compensate_best_effort(mutated)
                    raise RollbackVerificationError(
                        f"Post-restore state mismatch for layer '{layer_name}'."
                    )

        if store_layers:
            try:
                snapshot = StateSnapshot(state_id=state_id, layer_states=store_layers)
                return self._state_store.swap_active(snapshot, require_bound=True)
            except Exception as swap_exc:
                if mutated:
                    self._compensate(mutated, trigger_error=swap_exc)
                raise

        return None
