from abc import ABC, abstractmethod
from typing import Any, Dict
import random


def _serialize_rng_state(state: tuple) -> Dict[str, Any]:
    version, internal_state, gauss_next = state
    return {
        "version": int(version),
        "internal_state": [int(x) for x in internal_state],
        "gauss_next": None if gauss_next is None else float(gauss_next),
    }


def _deserialize_rng_state(data: Dict[str, Any]) -> tuple:
    return (
        int(data["version"]),
        tuple(int(x) for x in data["internal_state"]),
        None if data["gauss_next"] is None else float(data["gauss_next"]),
    )


class Policy(ABC):
    """Base policy interface implementing RestorableLayer for L4 rollback."""

    def __init__(self) -> None:
        self.update_count: int = 0
        self._layer_name: str = "policy"
        self._state_store: Any = None

    @property
    def layer_name(self) -> str:
        return getattr(self, "_layer_name", "policy")

    def bind_store(self, store: Any) -> None:
        store.bind_layer(self.layer_name)
        self._state_store = store

    def read_state(self) -> Any:
        store = getattr(self, "_state_store", None)
        if store is not None and store.active_snapshot is not None:
            return store.get_layer_state(self.layer_name)
        return self.snapshot_state()

    @abstractmethod
    def act(self, observation: Dict[str, Any]) -> Any:
        ...

    def update(self, trajectories: list) -> None:
        self.update_count = getattr(self, "update_count", 0) + 1

    def snapshot_state(self) -> Dict[str, Any]:
        """Returns a deterministic, JSON-serializable snapshot of policy state."""
        return {
            "update_count": int(getattr(self, "update_count", 0)),
        }

    def restore_state(self, state: Any) -> None:
        """Restores policy state from a verified checkpoint (RestorableLayer)."""
        if not isinstance(state, dict):
            raise TypeError("Policy.restore_state expects a dict snapshot.")
        self.update_count = int(state.get("update_count", 0))


class RandomPolicy(Policy):
    def __init__(self, seed: int = 0):
        super().__init__()
        self.rng = random.Random(seed)

    def act(self, observation: Dict[str, Any]) -> Any:
        kind = observation.get("kind")
        if kind == "classify_graph":
            return ("empty", [])
        if kind == "compute_arf":
            return (0, None)
        if kind == "agl_equiv":
            return self.rng.choice([True, False])
        return None

    def snapshot_state(self) -> Dict[str, Any]:
        state = super().snapshot_state()
        state["rng_state"] = _serialize_rng_state(self.rng.getstate())
        return state

    def restore_state(self, state: Any) -> None:
        super().restore_state(state)
        rng_state = state.get("rng_state")
        if rng_state is not None:
            self.rng.setstate(_deserialize_rng_state(rng_state))
