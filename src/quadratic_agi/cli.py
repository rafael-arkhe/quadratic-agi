import argparse

from .core.quadratic_audit_v7 import audit, gillot_langevin_reference
from .env.environment import QuadraticEnv
from .env.tasks import TaskGenerator
from .train.dataset import save_traces
from .train.policy import RandomPolicy
from .train.rlvr import train_rlvr


def main() -> None:
    parser = argparse.ArgumentParser(description="Quadratic AGI")
    sub = parser.add_subparsers(dest="cmd")

    p_audit = sub.add_parser("audit")
    p_audit.add_argument("--k", type=int, nargs="+", default=[4])
    p_audit.add_argument("--timeout", type=int, default=3600)
    p_audit.add_argument("--json", type=str, default=None)

    p_gen = sub.add_parser("generate")
    p_gen.add_argument("--kind", type=str, default="classify_graph")
    p_gen.add_argument("--k", type=int, default=4)
    p_gen.add_argument("--n", type=int, default=5)

    p_train = sub.add_parser("train")
    p_train.add_argument("--episodes", type=int, default=100)
    p_train.add_argument("--output", type=str, default="traces.jsonl")

    sub.add_parser("gl")

    args = parser.parse_args()

    if args.cmd == "audit":
        for k in args.k:
            audit(k, timeout=args.timeout)

    elif args.cmd == "generate":
        gen = TaskGenerator(seed=42)
        for i in range(args.n):
            task = gen.generate(args.kind, args.k)
            print(f"[{i}] {task.prompt}")
            print(f"    solução: {task.solution}")

    elif args.cmd == "train":
        env = QuadraticEnv(TaskGenerator(seed=42))
        policy = RandomPolicy(seed=42)
        traces = train_rlvr(policy, env, episodes=args.episodes)
        save_traces(traces, args.output)
        print(f"Traces salvos em {args.output}")

    elif args.cmd == "gl":
        gillot_langevin_reference()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
