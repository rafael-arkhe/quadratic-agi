from typing import Callable, Dict, Any
from .decomposition import TaskResult

class EvaluatorInstrument:
    """
    Main instrumenting tool to run a task on both bare and scaffolded models,
    collecting results for decomposition.
    """
    def __init__(self, bare_model_runner: Callable, scaffolded_model_runner: Callable):
        self.bare_model_runner = bare_model_runner
        self.scaffolded_model_runner = scaffolded_model_runner

    def evaluate_task(self, task_name: str, task_input: Any) -> TaskResult:
        """
        Runs the task on both runners and returns the aggregated TaskResult.
        """
        bare_score = self.bare_model_runner(task_input)
        scaffolded_score = self.scaffolded_model_runner(task_input)

        return TaskResult(
            task_name=task_name,
            bare_model_score=bare_score,
            scaffolded_model_score=scaffolded_score
        )
