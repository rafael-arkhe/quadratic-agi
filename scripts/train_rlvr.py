#!/usr/bin/env python3
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.dataset import save_traces
from quadratic_agi.train.policy import RandomPolicy
from quadratic_agi.train.rlvr import train_rlvr

if __name__ == "__main__":
    env = QuadraticEnv(TaskGenerator(seed=42))
    policy = RandomPolicy(seed=42)
    traces = train_rlvr(policy, env, episodes=1000)
    save_traces(traces, "traces.jsonl")
    print("Traces salvos em traces.jsonl")
