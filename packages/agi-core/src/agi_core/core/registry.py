import importlib.metadata
from collections.abc import Mapping
from typing import Any, Dict, Optional, Protocol, runtime_checkable

from .state_store import StateSnapshot, StateStore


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

    def resolve(self, name: str) -> Any:
        """
        Resolves and returns a registered plugin.
        """
        if name not in self._plugins:
            raise KeyError(f"Plugin '{name}' not found in registry.")
        return self._plugins[name]

    def validate_layers(self, layer_names: Any) -> None:
        """
        Validates that every layer name is registered, implements RestorableLayer,
        and is bound in StateStore.
        """
        for layer_name in layer_names:
            plugin = self.resolve(layer_name)
            if not isinstance(plugin, RestorableLayer):
                raise TypeError(
                    f"Plugin '{layer_name}' does not implement RestorableLayer."
                )
            if not self._state_store.is_bound(layer_name):
                raise KeyError(
                    f"Layer '{layer_name}' is not bound in Registry StateStore."
                )

    def restore_layers(
        self,
        layer_states: Mapping[str, Any],
        *,
        state_id: str = "restore",
    ) -> StateSnapshot:
        """
        Validates all target plugins and atomically swaps the active StateStore
        snapshot pointer so every registered layer observes the restored state
        simultaneously. Raises KeyError if a layer is missing/unbound or
        TypeError if a plugin does not implement RestorableLayer, without
        changing the active snapshot pointer.
        """
        if not isinstance(layer_states, Mapping):
            raise TypeError("layer_states must be a mapping.")
        self.validate_layers(layer_states.keys())
        snapshot = StateSnapshot(state_id=state_id, layer_states=layer_states)
        return self._state_store.swap_active(snapshot, require_bound=True)
