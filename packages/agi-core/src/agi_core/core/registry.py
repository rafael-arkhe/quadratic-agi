import importlib.metadata
from typing import Any, Dict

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
