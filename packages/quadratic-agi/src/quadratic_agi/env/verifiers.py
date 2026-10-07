from typing import Any
from .tasks import Task


def verify(task: Task, answer: Any) -> float:
    if task.solution is None:
        return 0.0

    if task.kind == "classify_graph":
        if isinstance(answer, (list, tuple)) and len(answer) == 2:
            gtype, cycles = answer
            return 1.0 if (gtype, list(cycles)) == (task.solution[0], task.solution[1]) else 0.0
        return 0.0

    if task.kind == "compute_arf":
        try:
            return 1.0 if tuple(answer) == task.solution else 0.0
        except TypeError:
            return 0.0

    if task.kind == "agl_equiv":
        return 1.0 if bool(answer) == task.solution else 0.0

    return 0.0
