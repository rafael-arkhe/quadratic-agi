from typing import Any, Optional
from .tasks import Task

_TRUE_LITERALS = frozenset({"true", "1"})
_FALSE_LITERALS = frozenset({"false", "0"})


def _parse_bool_strict(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in _TRUE_LITERALS:
            return True
        if normalized in _FALSE_LITERALS:
            return False
    return None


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
        parsed = _parse_bool_strict(answer)
        if parsed is None:
            return 0.0
        return 1.0 if parsed == task.solution else 0.0

    return 0.0
