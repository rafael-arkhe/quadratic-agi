import pytest

from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import Task, TaskGenerator
from quadratic_agi.env.verifiers import verify
from quadratic_agi.governance import CognitionBridgeClient, CognitionBridgeConfig
from quadratic_agi.train.self_play import run_self_play


@pytest.fixture
def governance_client():
    """Fixture de cliente de governança via arkhe_ann_py + ponte cognitiva IPC."""
    return CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="quadratic-agi-test",
            allow_deterministic_fallback=True,
        )
    )


def test_generate_task():
    gen = TaskGenerator(seed=0)
    task = gen.generate("classify_graph", k=4)
    assert task.kind == "classify_graph"
    assert task.solution is not None


def test_env(governance_client):
    env = QuadraticEnv(TaskGenerator(seed=0), governance_client=governance_client)
    obs = env.reset(kind="compute_arf", k=4)
    assert "prompt" in obs
    _, reward, done, info = env.step((0, None))
    assert isinstance(reward, float)
    assert done
    assert "lease_id" in info


def test_task_generator_k4_all_kinds_and_lazy_cache(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    orig_enum = tasks_mod.enumerate_quadratic_h
    calls = []

    def counting_enum(*args, **kwargs):
        calls.append((args, kwargs))
        return orig_enum(*args, **kwargs)

    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", counting_enum)

    gen = TaskGenerator(seed=0)
    classify_tasks = [gen.generate("classify_graph", k=4) for _ in range(50)]
    arf_tasks = [gen.generate("compute_arf", k=4) for _ in range(50)]
    agl_tasks = [gen.generate("agl_equiv", k=4) for _ in range(50)]

    assert len(calls) == 1
    assert len(classify_tasks) == 50
    assert any(t.solution[0] > 0 for t in arf_tasks)
    assert any(t.solution[1] is not None for t in arf_tasks)
    assert all(isinstance(t.solution, bool) for t in agl_tasks)


def test_task_generator_agl_equiv_rejects_none_and_k5(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    gen = TaskGenerator(seed=0)
    with pytest.raises(ValueError):
        gen.generate("agl_equiv", k=5)

    monkeypatch.setattr(tasks_mod, "is_agl_equivalent", lambda X, Y, k: None)
    with pytest.raises(ValueError):
        gen.generate("agl_equiv", k=4)


def test_verify_strict_boolean_parsing():
    task_true = Task(
        id="agl_true", kind="agl_equiv", prompt="", payload={}, solution=True
    )
    task_false = Task(
        id="agl_false", kind="agl_equiv", prompt="", payload={}, solution=False
    )

    assert verify(task_true, "False") == 0.0
    assert verify(task_true, "0") == 0.0
    assert verify(task_true, "invalido") == 0.0
    assert verify(task_true, True) == 1.0
    assert verify(task_true, "true") == 1.0
    assert verify(task_true, " True ") == 1.0
    assert verify(task_true, 1) == 0.0

    assert verify(task_false, False) == 1.0
    assert verify(task_false, "false") == 1.0
    assert verify(task_false, "0") == 1.0
    assert verify(task_false, "invalido") == 0.0
    assert verify(task_false, "") == 0.0
    assert verify(task_false, None) == 0.0
    assert verify(task_false, 0) == 0.0


def test_run_self_play_completeness_and_truncation(monkeypatch, governance_client):
    from quadratic_agi.train import self_play as sp_mod

    with pytest.raises(RuntimeError):
        run_self_play(
            k=4,
            timeout=120,
            max_solutions=100,
            require_complete=True,
            governance_client=governance_client,
        )

    partial = run_self_play(
        k=4,
        timeout=120,
        max_solutions=100,
        require_complete=False,
        governance_client=governance_client,
    )
    assert isinstance(partial, list)

    seen_counts = []
    orig_enum = sp_mod.enumerate_quadratic_h

    def recording_enum(*args, **kwargs):
        sols, timed_out = orig_enum(*args, **kwargs)
        seen_counts.append((len(sols), timed_out))
        return sols, timed_out

    monkeypatch.setattr(sp_mod, "enumerate_quadratic_h", recording_enum)
    full = run_self_play(
        k=4,
        timeout=120,
        governance_client=governance_client,
        checkpoint_window=4096,
    )
    assert seen_counts == [(13699, False)]
    assert len(full) > 0
    assert all(item["gtype"] == "cycle_4" for item in full)
