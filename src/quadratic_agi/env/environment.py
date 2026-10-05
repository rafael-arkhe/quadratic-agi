from typing import Any, Dict, Optional, Tuple

from .tasks import Task, TaskGenerator
from .verifiers import verify


class QuadraticEnv:
    def __init__(self, task_generator: TaskGenerator, max_steps: int = 10):
        self.task_generator = task_generator
        self.max_steps = max_steps
        self.task: Optional[Task] = None
        self.steps = 0

    def reset(self, kind: str = "classify_graph", k: int = 4) -> Dict[str, Any]:
        self.task = self.task_generator.generate(kind, k)
        self.steps = 0
        return {"prompt": self.task.prompt, "kind": self.task.kind}

    def step(self, action: Any) -> Tuple[Dict, float, bool, Dict]:
        if self.task is None:
            raise RuntimeError("Environment not reset")
        self.steps += 1
        reward = verify(self.task, action)
        done = True
        info = {"task_id": self.task.id, "solution": self.task.solution}
        return {}, reward, done, info
