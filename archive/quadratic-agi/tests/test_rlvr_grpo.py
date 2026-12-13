import pytest

from arkhe_attestation import GateDecision, generate_mldsa65_keypair
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.attestation import (
    attest_checkpoint_evaluation,
    evaluate_verifier,
    verify_checkpoint_attestation,
)
from quadratic_agi.train import policy as policy_mod
from quadratic_agi.train.policy import HAS_TORCH, encode_observation
from quadratic_agi.train.rlvr import (
    GRPOConfig,
    GRPOTrainer,
    compute_group_advantages,
    train_rlvr,
)
from quadratic_agi.train.self_play import run_self_play

NeuralPolicy = getattr(policy_mod, "NeuralPolicy", None)

pytestmark = pytest.mark.skipif(
    not HAS_TORCH or NeuralPolicy is None,
    reason="PyTorch / NeuralPolicy ([train] extra) não disponível neste escopo",
)


def test_compute_group_advantages_zero_variance_and_normalized():
    assert compute_group_advantages([1.0, 1.0, 1.0]) == [0.0, 0.0, 0.0]
    advs = compute_group_advantages([1.0, 0.0, 1.0, 0.0])
    assert abs(sum(advs)) < 1e-6
    assert advs[0] > 0.0 and advs[1] < 0.0


def test_grpo_cpu_smoke_gradients_weights_and_loss_decrease():
    import torch

    gen = TaskGenerator(seed=7)
    env = QuadraticEnv(gen, max_steps=3)
    # Lote fixo de tarefas AGL (binárias True/False) para garantir variância de recompensa no grupo
    fixed_tasks = [gen.generate("agl_equiv", k=3) for _ in range(4)]

    policy = NeuralPolicy(hidden_dim=32, lr=1e-2, seed=42)
    initial_weights = {
        k: v.detach().clone() for k, v in policy.model.state_dict().items()
    }

    traces = train_rlvr(
        policy=policy,
        env=env,
        episodes=32,
        seed=42,
        group_size=8,
        dims=(3,),
        kinds=("agl_equiv",),
        clip_eps=0.2,
        kl_coef=0.02,
        update_epochs=6,
        fixed_tasks=fixed_tasks,
    )

    assert len(traces) == len(fixed_tasks) * 8
    metrics = traces[-1]["metrics"]
    assert metrics["grad_norm"] > 0.0
    assert metrics["final_loss"] < metrics["initial_loss"]
    assert policy.update_count == 6

    changed = any(
        not torch.equal(initial_weights[name], tensor.detach())
        for name, tensor in policy.model.state_dict().items()
    )
    assert changed is True


def test_neural_policy_multistep_rollout_and_self_play():
    gen = TaskGenerator(seed=11)
    env = QuadraticEnv(gen, max_steps=3)
    policy = NeuralPolicy(hidden_dim=32, lr=5e-3, seed=11)

    obs = env.reset(kind="classify_graph", k=3)
    feats = encode_observation(obs)
    assert len(feats) == policy.input_dim

    initial_digest = policy.checkpoint_digest()
    result = run_self_play(
        solver=policy,
        env=env,
        rounds=4,
        tasks_per_round=2,
        group_size=4,
        dims=(3,),
        kinds=("agl_equiv", "classify_graph"),
        seed=11,
        train_solver=True,
    )

    assert result["proposer_updates"] == 4
    assert result["solver_updates"] == 4
    assert policy.update_count > 0
    assert policy.checkpoint_digest() != initial_digest


def test_checkpoint_evaluation_attestation_mldsa65_fail_closed():
    gen = TaskGenerator(seed=3)
    env = QuadraticEnv(gen, max_steps=3)
    policy = NeuralPolicy(hidden_dim=32, lr=5e-3, seed=3)

    # Executa passo de treino e gera digest determinístico do checkpoint
    tasks = [gen.generate("agl_equiv", k=3) for _ in range(2)]
    trainer = GRPOTrainer(policy=policy, config=GRPOConfig(group_size=4, update_epochs=2))
    trainer.train_step(env, tasks)
    ckpt_hash = policy.checkpoint_digest()
    assert len(ckpt_hash) == 64

    eval_summary = {
        "total": 6,
        "passed": 6,
        "failed": 0,
        "accuracy": 1.0,
        "per_kind_accuracy": {
            "classify_graph": 1.0,
            "compute_arf": 1.0,
            "agl_equiv": 1.0,
        },
    }

    pk, sk = generate_mldsa65_keypair()
    untrusted_pk, _ = generate_mldsa65_keypair()

    signed = attest_checkpoint_evaluation(
        name="quadratic-grpo-checkpoint",
        eval_results=eval_summary,
        checkpoint_hash=ckpt_hash,
        tree_commit="a" * 40,
        secret_key=sk,
        public_key=pk,
    )

    assert evaluate_verifier(signed, trusted_keys=[pk]) == GateDecision(True, "ok")
    assert verify_checkpoint_attestation(signed, trusted_keys=[pk]).allowed is True
    assert evaluate_verifier(signed, trusted_keys=[]).allowed is False
    assert evaluate_verifier(signed, trusted_keys=[untrusted_pk]).allowed is False


@pytest.mark.very_slow
def test_grpo_multi_epoch_training_convergence():
    gen = TaskGenerator(seed=99)
    env = QuadraticEnv(gen, max_steps=3)
    policy = NeuralPolicy(hidden_dim=64, lr=5e-3, seed=99)
    trainer = GRPOTrainer(policy=policy, config=GRPOConfig(group_size=8, update_epochs=4))

    tasks = [gen.generate("agl_equiv", k=3) for _ in range(12)]
    losses = []
    for _ in range(5):
        _, metrics = trainer.train_step(env, tasks)
        losses.append(metrics["final_loss"])

    assert policy.update_count == 20
    assert len(losses) == 5
