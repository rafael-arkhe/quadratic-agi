import json
from typing import Any


def save_traces(traces: list[dict[str, Any]], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for t in traces:
            f.write(json.dumps(t, default=str) + "\n")


def load_traces(path: str) -> list[dict[str, Any]]:
    traces = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            traces.append(json.loads(line))
    return traces
