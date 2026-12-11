import copy
import importlib.metadata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Dict, Protocol, runtime_checkable


@runtime_checkable
class RestorableLayer(Protocol):
    """Protocol for registered layer plugins that support state restoration."""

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

    def resolve(self, name: str) -> Any:
        """
        Resolves and returns a registered plugin.
        """
        if name not in self._plugins:
            raise KeyError(f"Plugin '{name}' not found in registry.")
        return self._plugins[name]

    def restore_layers(self, layer_states: Mapping[str, Any]) -> None:
        """
        Validates all target plugins and applies deep-copied states to every layer
        in layer_states. Raises KeyError if a layer is missing or TypeError if a
        plugin does not implement RestorableLayer, without mutating any layer.
        """
        targets: list[tuple[RestorableLayer, Any]] = []
        for layer_name, state in layer_states.items():
            plugin = self.resolve(layer_name)
            if not isinstance(plugin, RestorableLayer):
                raise TypeError(
                    f"Plugin '{layer_name}' does not implement RestorableLayer."
                )
            targets.append((plugin, _clone_state(state)))

        for plugin, state_copy in targets:
            plugin.restore_state(state_copy)
