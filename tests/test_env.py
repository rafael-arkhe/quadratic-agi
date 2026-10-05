from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator


def test_generate_task():
    gen = TaskGenerator(seed=0)
    task = gen.generate("classify_graph", k=4)
    assert task.kind == "classify_graph"
    assert task.solution is not None


def test_env():
    env = QuadraticEnv(TaskGenerator(seed=0))
    obs = env.reset(kind="compute_arf", k=4)
    assert "prompt" in obs
    _, reward, done, info = env.step((0, None))
    assert isinstance(reward, float)
    assert done
