from typing import Dict, List
import random

from ..env.environment import QuadraticEnv
from .policy import Policy


def train_rlvr(
    policy: Policy,
    env: QuadraticEnv,
    episodes: int = 1000,
    seed: int = 0,
) -> List[Dict]:
    rng = random.Random(seed)
    kinds = ["classify_graph", "compute_arf", "agl_equiv"]
    trajectories = []

    for ep in range(episodes):
        kind = rng.choice(kinds)
        obs = env.reset(kind=kind, k=4)
        action = policy.act(obs)
        _, reward, done, info = env.step(action)
        trajectories.append(
            {
                "episode": ep,
                "kind": kind,
                "observation": obs,
                "action": action,
                "reward": reward,
                "info": info,
            }
        )

    policy.update(trajectories)
    return trajectories
