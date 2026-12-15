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


def test_task_generator_k5_non_agl_without_boolcrypt_forwards_bounds(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    monkeypatch.setattr(tasks_mod, "HAS_BOOLCRYPT", False)
    orig_enum = tasks_mod.enumerate_quadratic_h
    recorded_calls = []

    def spy_enum(k, *args, **kwargs):
        recorded_calls.append((k, args, kwargs))
        return orig_enum(k, *args, **kwargs)

    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", spy_enum)

    gen = TaskGenerator(seed=0)
    t_graph = gen.generate("classify_graph", k=5, timeout=2, max_solutions=4)
    assert t_graph.kind == "classify_graph"
    assert t_graph.metadata["k"] == 5
    assert t_graph.metadata["bounded_search"] is True
    assert t_graph.solution is not None

    t_arf = gen.generate("compute_arf", k=5, timeout=2, max_solutions=4)
    assert t_arf.kind == "compute_arf"
    assert t_arf.metadata["k"] == 5
    assert t_arf.solution is not None

    assert len(recorded_calls) == 1
    assert recorded_calls[0][0] == 5
    assert recorded_calls[0][2]["timeout"] == 2
    assert recorded_calls[0][2]["max_solutions"] == 4

    with pytest.raises(ValueError, match="boolcrypt"):
        gen.generate("agl_equiv", k=5, timeout=2, max_solutions=4)


def test_verify_strict_boolean_parsing():
    task_true = Task(id="agl_true", kind="agl_equiv", prompt="", payload={}, solution=True)
    task_false = Task(id="agl_false", kind="agl_equiv", prompt="", payload={}, solution=False)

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


def test_tasks_module_imports_and_resolves_type_hints_without_name_error():
    import importlib
    import typing

    from quadratic_agi.env import tasks as tasks_mod

    reloaded = importlib.reload(tasks_mod)
    assert hasattr(reloaded, "TaskGenerator")
    gen = reloaded.TaskGenerator(seed=0)
    assert isinstance(gen, reloaded.TaskGenerator)
    hints = typing.get_type_hints(reloaded.TaskGenerator._sample_bounded_pool)
    assert hints["return"] == list[dict]


def test_quadratic_agi_public_submodules_import_cleanly():
    import importlib
    import pkgutil

    import quadratic_agi

    imported = []
    for mod in pkgutil.walk_packages(quadratic_agi.__path__, prefix="quadratic_agi."):
        if any(part.startswith("_") for part in mod.name.split(".")):
            continue
        importlib.import_module(mod.name)
        imported.append(mod.name)

    assert "quadratic_agi.env.tasks" in imported
    assert "quadratic_agi.governance" in imported
    assert "quadratic_agi.train.evidence" in imported
