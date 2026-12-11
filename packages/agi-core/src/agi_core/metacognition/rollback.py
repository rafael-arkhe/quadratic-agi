import copy
from typing import Any, Callable, Dict, Optional


class Checkpoint:
    """Represents a saved state across different layers."""
    def __init__(self, state_id: str, layer_states: Dict[str, Any]):
        self.state_id = state_id
        self.layer_states = layer_states


class RollbackManager:
    """
    Manages state reversal (checkpoints) to ensure consistent
    recovery across all cognitive layers when an interrupt occurs.
    """
    def __init__(
        self,
        restore_hooks: Optional[Dict[str, Callable[[Any], None]]] = None,
    ):
        self.checkpoints: Dict[str, Checkpoint] = {}
        self.current_state_id: Optional[str] = None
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
        Saves a consistent checkpoint of all layers.
        """
        self.checkpoints[state_id] = Checkpoint(state_id, copy.deepcopy(layer_states))
        self.current_state_id = state_id

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Retrieves the checkpoint for the given state_id and applies restored state
        to any registered layer restore hooks.
        Raises ValueError if the checkpoint is not found.
        """
        if state_id not in self.checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' not found.")

        checkpoint = self.checkpoints[state_id]
        for layer_name, state in checkpoint.layer_states.items():
            hook = self._restore_hooks.get(layer_name)
            if hook is not None:
                hook(copy.deepcopy(state))

        self.current_state_id = state_id
        return Checkpoint(checkpoint.state_id, copy.deepcopy(checkpoint.layer_states))
