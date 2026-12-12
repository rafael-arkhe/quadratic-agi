import pytest

from arkhe_attestation import GateDecision, generate_mldsa65_keypair
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.attestation import (
    attest_evaluation_summary,
    evaluate_verifier,
)
from quadratic_agi.train.policy import RandomPolicy, TabularReinforcePolicy
from quadratic_agi.train.rlvr import evaluate_policy, train_rlvr
from quadratic_agi.train.self_play import TaskProposer, run_self_play


@pytest.fixture(scope="module")
def shared_task_generator():
    return TaskGenerator(seed=0)


def test_quadratic_env_multistep_stateful_observations(shared_task_generator):
    env = QuadraticEnv(shared_task_generator, max_steps=4)
    obs0 = env.reset(kind="classify_graph", k=3)
    assert obs0["step"] == 0
    assert obs0["remaining_budget"] == 4
    assert obs0["tool_feedback"] == {}
    assert obs0["done"] is False

    obs1, r1, done1, info1 = env.step({"type": "inspect", "tool": "graph_stats"})
    assert done1 is False
    assert r1 == 0.0
    assert obs1["step"] == 1
    assert obs1["remaining_budget"] == 3
    assert "graph_stats" in obs1["tool_feedback"]
    assert "num_edges" in obs1["tool_feedback"]["graph_stats"]
    assert info1["done_reason"] == "in_progress"

    obs2, r2, done2, info2 = env.step({"type": "inspect", "tool": "summary"})
    assert done2 is False
    assert r2 == 0.0
    assert obs2["step"] == 2
    assert obs2["remaining_budget"] == 2
    assert "summary" in obs2["tool_feedback"]

    solution = env.task.solution
    obs3, r3, done3, info3 = env.step({"type": "submit", "answer": solution})
    assert done3 is True
    assert r3 == 1.0
    assert obs3["step"] == 3
    assert obs3["remaining_budget"] == 1
    assert obs3["done"] is True
    assert info3["done_reason"] == "submit"

    with pytest.raises(RuntimeError):
        env.step({"type": "submit", "answer": solution})


def test_quadratic_env_terminates_at_max_steps(shared_task_generator):
    env = QuadraticEnv(shared_task_generator, max_steps=2)
    env.reset(kind="compute_arf", k=3)

    _, r1, done1, info1 = env.step({"type": "inspect", "tool": "arf_features"})
    assert done1 is False
    assert r1 == 0.0
    assert info1["remaining_budget"] == 1

    obs2, r2, done2, info2 = env.step({"type": "inspect", "tool": "summary"})
    assert done2 is True
    assert r2 == 0.0
    assert obs2["step"] == 2
    assert obs2["remaining_budget"] == 0
    assert info2["done_reason"] == "max_steps"


def test_task_generator_curriculum_and_k5_gating(monkeypatch, shared_task_generator):
    from quadratic_agi.env import tasks as tasks_mod

    ks = [
        shared_task_generator.curriculum_k(i, 9, k_schedule=(2, 3, 4))
        for i in range(9)
    ]
    assert ks == [2, 2, 2, 3, 3, 3, 4, 4, 4]

    task = shared_task_generator.sample_curriculum(
        step=0, total_steps=6, k_schedule=(2, 3)
    )
    assert task.payload["k"] == 2
    assert task.metadata["curriculum_k"] == 2

    # Sem HAS_BOOLCRYPT, k=5 deve falhar explicitamente.
    monkeypatch.setattr(tasks_mod, "HAS_BOOLCRYPT", False)
    gen_no_bc = TaskGenerator(seed=0)
    with pytest.raises(ValueError):
        gen_no_bc.generate("classify_graph", k=5)

    # Com HAS_BOOLCRYPT ativo, k=5 usa busca CP-SAT limitada explícita.
    bounded_calls = []

    def fake_bounded_enum(k, timeout=3600, max_solutions=1_000_000, verbose=False):
        bounded_calls.append((k, timeout, max_solutions))
        sol = {"a0": 0, "a": [0] * k, "aij": {(0, 1): 1}}
        return [sol], True

    monkeypatch.setattr(tasks_mod, "HAS_BOOLCRYPT", True)
    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", fake_bounded_enum)
    gen_bc = TaskGenerator(seed=0, k5_timeout=3, k5_max_solutions=25)
    t5 = gen_bc.generate("classify_graph", k=5)
    assert t5.payload["k"] == 5
    assert t5.metadata["bounded_search"] is True
    assert bounded_calls == [(5, 3, 25)]


def test_train_rlvr_deterministic_and_beats_random_policy(shared_task_generator):
    env_a = QuadraticEnv(shared_task_generator, max_steps=4)
    env_b = QuadraticEnv(shared_task_generator, max_steps=4)

    policy_a = TabularReinforcePolicy(seed=7)
    policy_b = TabularReinforcePolicy(seed=7)
    init_checksum = policy_a.parameter_checksum()

    # Reprodutibilidade determinística com mesma seed e geradores equivalentes
    env_det_1 = QuadraticEnv(TaskGenerator(seed=11), max_steps=4)
    env_det_2 = QuadraticEnv(TaskGenerator(seed=11), max_steps=4)
    train_rlvr(policy_a, env_det_1, episodes=90, seed=5, batch_size=10, k_schedule=(2, 3))
    train_rlvr(policy_b, env_det_2, episodes=90, seed=5, batch_size=10, k_schedule=(2, 3))
    assert policy_a.parameter_checksum() != init_checksum
    assert policy_a.parameter_checksum() == policy_b.parameter_checksum()
    assert policy_a.update_steps == 9

    # Treinamento completo em currículo k <= 4 superando RandomPolicy em split fixo
    trained_policy = TabularReinforcePolicy(seed=0)
    train_rlvr(
        trained_policy,
        env_a,
        episodes=480,
        seed=0,
        batch_size=16,
        k_schedule=(2, 3, 4),
    )

    random_policy = RandomPolicy(seed=42)
    rand_eval = evaluate_policy(
        random_policy,
        env_b,
        episodes=120,
        k_values=(2, 3, 4),
        seed=999,
        greedy=False,
    )
    trained_eval = evaluate_policy(
        trained_policy,
        env_b,
        episodes=120,
        k_values=(2, 3, 4),
        seed=999,
        greedy=True,
    )

    assert trained_eval["mean_reward"] > rand_eval["mean_reward"] + 0.35
    assert trained_eval["mean_reward"] >= 0.75
    assert trained_eval["mean_steps"] > 1.5


def test_interactive_self_play_proposer_solver(shared_task_generator):
    env = QuadraticEnv(shared_task_generator, max_steps=4)
    proposer = TaskProposer(k_values=(2, 3, 4), seed=3)
    solver = TabularReinforcePolicy(seed=3)
    init_checksum = solver.parameter_checksum()

    metrics = run_self_play(
        solver=solver,
        env=env,
        episodes=120,
        k_values=(2, 3, 4),
        batch_size=12,
        seed=3,
        proposer=proposer,
    )

    assert metrics["episodes"] == 120
    assert solver.parameter_checksum() != init_checksum
    assert solver.update_steps == 10
    assert metrics["mean_steps"] > 1.0
    assert len(metrics["trajectories"]) == 120
    assert all(
        stat["count"] >= 1.0 for stat in metrics["proposer_stats"].values()
    )


def test_training_emits_verified_mldsa65_attestation(shared_task_generator):
    pk, sk = generate_mldsa65_keypair()
    other_pk, _ = generate_mldsa65_keypair()

    env = QuadraticEnv(shared_task_generator, max_steps=4)
    policy = TabularReinforcePolicy(seed=0)
    trajectories = train_rlvr(
        policy,
        env,
        episodes=60,
        seed=0,
        batch_size=15,
        k_schedule=(2, 3),
        attestation_keypair=(pk, sk),
    )

    assert "attestation" in trajectories[-1]
    assert trajectories[-1]["attestation_decision"] == GateDecision(True, "ok")

    eval_summary = evaluate_policy(
        policy, env, episodes=30, k_values=(2, 3), seed=123, greedy=True
    )
    signed, decision = attest_evaluation_summary(
        eval_summary,
        secret_key=sk,
        public_key=pk,
        name="quadratic-rlvr-eval",
    )
    assert decision == GateDecision(True, "ok")
    assert evaluate_verifier(signed, trusted_keys=[pk]) == GateDecision(True, "ok")
    assert evaluate_verifier(signed, trusted_keys=[other_pk]).allowed is False
    assert evaluate_verifier(signed, trusted_keys=[]).allowed is False
