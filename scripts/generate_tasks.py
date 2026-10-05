#!/usr/bin/env python3
from quadratic_agi.env.tasks import TaskGenerator

if __name__ == "__main__":
    gen = TaskGenerator(seed=42)
    for kind in ["classify_graph", "compute_arf", "agl_equiv"]:
        task = gen.generate(kind, k=4)
        print(f"{kind}: {task.prompt}")
        print(f"  solução: {task.solution}")
