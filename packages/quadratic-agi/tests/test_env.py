import pytest

from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import Task, TaskGenerator
from quadratic_agi.env.verifiers import verify
from quadratic_agi.train.self_play import run_self_play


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


def test_env_multistep_tools_and_max_steps_truncation():
    env = QuadraticEnv(TaskGenerator(seed=0), max_steps=3)
    obs0 = env.reset(kind="classify_graph", k=3)
    assert obs0["kind"] == "classify_graph"
    assert obs0["k"] == 3
    assert obs0["step"] == 0
    assert obs0["remaining_steps"] == 3
    assert "available_tools" in obs0 and "compute_edges" in obs0["available_tools"]

    obs1, r1, done1, info1 = env.step({"tool": "inspect_polynomial"})
    assert not done1
    assert r1 == 0.0
    assert obs1["step"] == 1
    assert len(obs1["history"]) == 1
    assert info1["tool"] == "inspect_polynomial"

    obs2, r2, done2, info2 = env.step({"tool": "compute_edges"})
    assert not done2
    assert r2 == 0.0
    assert obs2["step"] == 2
    assert len(obs2["history"]) == 2
    gtype = info2["tool_output"]["graph_class"]
    cycles = info2["tool_output"]["cycles"]

    obs3, r3, done3, info3 = env.step({"tool": "submit", "answer": (gtype, cycles)})
    assert done3
    assert r3 == 1.0
    assert info3["submitted"] is True
    assert info3["truncated"] is False
    assert obs3["step"] == 3

    # Verifica truncamento em max_steps sem submit
    env.reset(kind="compute_arf", k=3)
    for step_idx in range(1, 4):
        obs_t, r_t, done_t, info_t = env.step({"tool": "inspect_polynomial"})
        assert obs_t["step"] == step_idx
        assert r_t == 0.0
        if step_idx < 3:
            assert not done_t
            assert info_t["truncated"] is False
        else:
            assert done_t
            assert info_t["truncated"] is True


def test_task_generator_hybrid_k5_bounded_sampling(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    fake_sol = {
        "a0": 0,
        "a": [0, 0, 0, 0, 0],
        "aij": {(i, j): (4 if (i, j) == (0, 1) else 0) for i in range(5) for j in range(i + 1, 5)},
    }
    recorded_calls = []

    def fake_enum(k, timeout=3600, max_solutions=1_000_000, verbose=True):
        recorded_calls.append((k, timeout, max_solutions))
        return [fake_sol], True

    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", fake_enum)
    gen = TaskGenerator(seed=0, bounded_timeout=5, bounded_batch_size=16)

    t_graph = gen.generate("classify_graph", k=5)
    t_arf = gen.generate("compute_arf", k=5)
    assert t_graph.payload["k"] == 5
    assert t_graph.solution == ("edge", [])
    assert t_arf.payload["k"] == 5
    assert t_arf.solution is not None
    assert recorded_calls == [(5, 5, 16)]

    # Com HAS_BOOLCRYPT habilitado, agl_equiv em k=5 usa o amostrador limitado
    monkeypatch.setattr(tasks_mod, "HAS_BOOLCRYPT", True)
    monkeypatch.setattr(tasks_mod, "is_agl_equivalent", lambda X, Y, k: True)
    t_agl = gen.generate("agl_equiv", k=5)
    assert t_agl.solution is True


def test_run_self_play_interactive_proposer_solver():
    from quadratic_agi.train.policy import RandomPolicy

    env = QuadraticEnv(TaskGenerator(seed=0), max_steps=3)
    solver = RandomPolicy(seed=0)
    result = run_self_play(
        solver=solver,
        env=env,
        rounds=4,
        tasks_per_round=2,
        group_size=2,
        dims=(3,),
        kinds=("classify_graph", "compute_arf", "agl_equiv"),
        seed=0,
        train_solver=True,
    )
    assert len(result["rounds"]) == 4
    assert result["proposer_updates"] == 4
    assert result["solver_updates"] == 4
    assert isinstance(result["final_solver_elo"], float)
    assert isinstance(result["final_proposer_elo"], float)
    assert set(result["family_pass_rates"].keys()) == {
        "classify_graph",
        "compute_arf",
        "agl_equiv",
    }
    for rec in result["rounds"]:
        assert 0.0 <= rec["pass_rate"] <= 1.0
        assert "solver_elo" in rec and "proposer_elo" in rec
        assert "proposer_weights" in rec
