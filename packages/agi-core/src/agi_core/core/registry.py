import copy
import importlib.metadata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Dict, Protocol, runtime_checkable


class RollbackCompensationError(RuntimeError):
    """Raised when compensating rollback after a mid-restore failure fails."""


class RollbackVerificationError(RuntimeError):
    """Raised when post-restore live state fails verification against target state."""


@runtime_checkable
class RestorableLayer(Protocol):
    """Protocol for registered layer plugins that support state capture and restoration."""

    def capture_state(self) -> Any:
        """Captures and returns the layer's current live state."""
        ...

    def restore_state(self, state: Any) -> None:
        """Restores the layer to the provided checkpoint state."""
        ...


def _clone_state(value: Any) -> Any:
    """Deep-copies state values while converting read-only MappingProxyType views to dicts."""
    if isinstance(value, MappingProxyType):
        return {k: _clone_state(v) for k, v in value.items()}
    if isinstance(value, dict):
        return {k: _clone_state(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clone_state(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_clone_state(item) for item in value)
    return copy.deepcopy(value)


class Registry:
    """
    Registry for dynamic plugin discovery via entry_points.
    This allows decoupling the orchestrator from specific layer implementations.
    """
    def __init__(self):
        self._plugins: Dict[str, Any] = {}

    def discover_plugins(self, group_name: str) -> None:
        """
        Discovers plugins registered under the given entry_point group name.
        """
        # Note: Depending on Python version, importlib.metadata.entry_points()
        # may return a dict or an EntryPoints object.
        eps = importlib.metadata.entry_points()
        if hasattr(eps, "select"):
            # Python 3.10+
            group_eps = eps.select(group=group_name)
        else:
            # Python < 3.10
            group_eps = eps.get(group_name, [])

        for ep in group_eps:
            plugin_class = ep.load()
            self.register(ep.name, plugin_class)

    def register(self, name: str, plugin_class: Any) -> None:
        """
        Registers a specific plugin.
        """
        self._plugins[name] = plugin_class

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
        mutated: list[tuple[str, RestorableLayer, Any]],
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
        mutated: list[tuple[str, RestorableLayer, Any]],
    ) -> None:
        for _, plugin, pre_state in reversed(mutated):
            try:
                plugin.restore_state(_clone_state(pre_state))
            except Exception:
                pass

    def restore_layers(self, layer_states: Mapping[str, Any]) -> None:
        """
        Validates all target plugins and executes a four-phase restore:
        1. Pre-rollback capture of live state for all target layers.
        2. Sequential application of deep-copied target states.
        3. Post-restore verification of live state against target states.
        4. Compensating restores in reverse order if any apply or verification step fails.

        Raises KeyError if a layer is missing or TypeError if a plugin does not
        implement RestorableLayer, without mutating any layer.
        """
        targets: list[tuple[str, RestorableLayer, Any]] = []
        for layer_name, state in layer_states.items():
            plugin = self.resolve(layer_name)
            if not isinstance(plugin, RestorableLayer):
                raise TypeError(
                    f"Plugin '{layer_name}' does not implement RestorableLayer."
                )
            targets.append((layer_name, plugin, _clone_state(state)))

        # Phase 1: Capture pre-rollback live state for all target layers.
        snapshots: list[tuple[str, RestorableLayer, Any, Any]] = []
        for layer_name, plugin, state_copy in targets:
            pre_state = _clone_state(plugin.capture_state())
            snapshots.append((layer_name, plugin, state_copy, pre_state))

        # Phase 2: Apply target states with compensating rollback on failure.
        mutated: list[tuple[str, RestorableLayer, Any]] = []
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
