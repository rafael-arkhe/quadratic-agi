import copy
from typing import Any, Dict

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
    def __init__(self):
        self.checkpoints: Dict[str, Checkpoint] = {}
        self.current_state_id = None

    def save_checkpoint(self, state_id: str, layer_states: Dict[str, Any]) -> None:
        """
        Saves a consistent checkpoint of all layers.
        """
        self.checkpoints[state_id] = Checkpoint(state_id, copy.deepcopy(layer_states))
        self.current_state_id = state_id

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Retrieves the checkpoint for the given state_id to allow layers
        to revert to that state.
        Raises ValueError if the checkpoint is not found.
        """
        if state_id not in self.checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' not found.")

        # In a real implementation, this would trigger the actual state
        # restoration across the layer registries. Here we return the checkpoint.
        self.current_state_id = state_id
        return self.checkpoints[state_id]
