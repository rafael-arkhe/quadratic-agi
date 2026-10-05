from abc import ABC, abstractmethod
from typing import Any, Dict
import random


class Policy(ABC):
    @abstractmethod
    def act(self, observation: Dict[str, Any]) -> Any:
        ...

    def update(self, trajectories: list) -> None:
        pass


class RandomPolicy(Policy):
    def __init__(self, seed: int = 0):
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
