from dataclasses import dataclass
from typing import Dict

@dataclass
class TaskResult:
    task_name: str
    bare_model_score: float      # Score without scaffolding
    scaffolded_model_score: float # Score with scaffolding (e.g., CoT, MACI)

class DecompositionInstrument:
    """
    Instrument to decompose performance gains between the raw model
    and the scaffolding/harness.
    """
    def decompose(self, result: TaskResult) -> Dict[str, float]:
        """
        Decomposes the score to find the exact contribution of the scaffold.
        """
        scaffold_contribution = result.scaffolded_model_score - result.bare_model_score

        return {
            "model_capacity": result.bare_model_score,
            "scaffold_contribution": scaffold_contribution,
            "total_score": result.scaffolded_model_score
        }
