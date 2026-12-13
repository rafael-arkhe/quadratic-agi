import pytest

from quadratic_agi.env.tasks import Task, TaskGenerator
from quadratic_agi.env.verifiers import verify


def test_generate_task():
    gen = TaskGenerator(seed=0)
    task = gen.generate("classify_graph", k=4)
    assert task.kind == "classify_graph"
    assert task.solution is not None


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


def test_task_generator_k5_non_agl_without_boolcrypt_and_forwards_bounds(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "HAS_BOOLCRYPT", False)

    calls = []
    orig_enum = tasks_mod.enumerate_quadratic_h

    def recording_enum(k, timeout=3600, max_solutions=1_000_000, verbose=True):
        calls.append((k, timeout, max_solutions))
        return orig_enum(
            k, timeout=timeout, max_solutions=max_solutions, verbose=verbose
        )

    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", recording_enum)

    gen = TaskGenerator(seed=0)
    t_classify = gen.generate("classify_graph", k=5, timeout=2, max_solutions=4)
    t_arf = gen.generate("compute_arf", k=5, timeout=2, max_solutions=4)

    assert t_classify.kind == "classify_graph"
    assert t_classify.metadata["k"] == 5
    assert t_classify.metadata["bounded_search"] is True
    assert t_arf.kind == "compute_arf"
    assert t_arf.metadata["k"] == 5
    assert calls == [(5, 2, 4)]

    # Novos limites por chamada devem ser respeitados em vez de ignorados
    gen.generate("classify_graph", k=5, timeout=3, max_solutions=2)
    assert calls == [(5, 2, 4), (5, 3, 2)]

    # agl_equiv para k=5 continua exigindo boolcrypt
    with pytest.raises(ValueError):
        gen.generate("agl_equiv", k=5, timeout=2, max_solutions=4)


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
