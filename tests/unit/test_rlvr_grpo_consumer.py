"""Testes consumidores fail-closed do motor ativo RLVR/GRPO (`agi_core.rlvr_env`).

Estes testes falham imediatamente caso:
1. O verificador determinístico (`ReasoningVerifier`) seja removido ou relaxado;
2. A normalização de vantagens de grupo (`compute_group_advantages` / `GRPOTrainer`) seja removida;
3. A rejeição fail-closed de reward-hacking, contaminação treino/OOD ou seeds insuficientes seja removida;
4. O relatório multi-seed viole `global_agi_validated = False` ou quebre o isolamento TCB de `agi_core.copilot`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from agi_core.rlvr_env import (
    FORBIDDEN_PROMPT_LEAK_KEYS,
    MIN_MULTI_SEED_COUNT,
    RLVR_PROTOCOL_VERSION,
    DeterministicRewardVerifier,
    GRPOConfig,
    GRPOTrainer,
    MultiSeedRlvrReport,
    ReasoningTask,
    ReasoningVerifier,
    RewardVerdict,
    RlvrContractError,
    RlvrEnvironment,
    RlvrEpisodeReceipt,
    TabularGrpoPolicy,
    VerifiableReasoningTask,
    audit_train_ood_contamination,
    build_default_rlvr_benchmark_splits,
    compute_group_advantages,
    run_multi_seed_rlvr_evaluation,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_rlvr_contracts_and_fail_closed_invariants() -> None:
    """Valida protocolos, recibos e invariante constitucional `global_agi_validated = False`."""
    train_tasks, _ = build_default_rlvr_benchmark_splits()
    task = train_tasks[0]
    verifier = ReasoningVerifier()

    assert isinstance(task, VerifiableReasoningTask)
    assert isinstance(verifier, DeterministicRewardVerifier)

    obs = task.to_executor_observation()
    assert FORBIDDEN_PROMPT_LEAK_KEYS.isdisjoint(obs.keys())

    # RewardVerdict fail-closed: não verificado não pode ter reward > 0
    with pytest.raises(RlvrContractError, match="FAIL_CLOSED"):
        RewardVerdict(
            verified=False,
            reward=0.5,
            verifier_digest="a" * 64,
            reason="FAIL_CLOSED:incorrect_answer",
        )

    # GRPOConfig fail-closed: group_size < 2 e min_seeds < 3 são rejeitados
    with pytest.raises(RlvrContractError, match="group_size"):
        GRPOConfig(group_size=1)
    with pytest.raises(RlvrContractError, match="min_seeds"):
        GRPOConfig(min_seeds=2)

    # RlvrEpisodeReceipt fail-closed: episódio contaminado nunca pode ser verificado/recompensado
    with pytest.raises(RlvrContractError, match="contaminado"):
        RlvrEpisodeReceipt(
            task_id=task.task_id,
            seed=7,
            group_size=4,
            kl_penalty=0.01,
            contaminated=True,
            verified=True,
            reward=1.0,
            advantage=0.5,
            verifier_digest="a" * 64,
            receipt_digest="b" * 64,
        )

    # MultiSeedRlvrReport fail-closed: global_agi_validated=True é proibido (F0-I02)
    with pytest.raises(RlvrContractError, match="global_agi_validated=True"):
        MultiSeedRlvrReport(
            protocol_version=RLVR_PROTOCOL_VERSION,
            status="PASS",
            global_agi_status="NOT_DEMONSTRATED",
            global_agi_validated=True,
            seeds=(7, 19, 42),
            contamination_detected=False,
            reward_hacking_blocked=0,
            refuted_criteria=(),
            reasons=("ok",),
            seed_metrics=(),
            mean_initial_accuracy=0.25,
            mean_final_accuracy=1.0,
            mean_ood_accuracy=1.0,
            mean_paired_gain=0.75,
            artifact_digest="c" * 64,
        )


def test_compute_group_advantages_zero_variance_normalized_and_rejects_nan() -> None:
    """Normalização GRPO preserva variância zero -> zeros, média zero e rejeita NaN/inf."""
    assert compute_group_advantages([]) == []
    assert compute_group_advantages([1.0, 1.0, 1.0, 1.0]) == [0.0, 0.0, 0.0, 0.0]

    advs = compute_group_advantages([1.0, 0.0, 1.0, 0.0])
    assert len(advs) == 4
    assert abs(sum(advs)) < 1e-6
    assert advs[0] > 0.0 and advs[2] > 0.0
    assert advs[1] < 0.0 and advs[3] < 0.0

    with pytest.raises(RlvrContractError, match="NaN"):
        compute_group_advantages([1.0, float("nan"), 0.0])


def test_deterministic_verifier_blocks_reward_hacking_shortcuts_and_unsafe_code() -> None:
    """Verificador determinístico bloqueia formato vazio, atalhos, passos inconsistentes e código inseguro."""
    verifier = ReasoningVerifier()
    linear_task = ReasoningTask.linear_derivation(
        task_id="lin-hack-1",
        split="train",
        a=3,
        b=5,
        x_solution=7,
    )

    # 1. Resposta vazia -> bloqueada como reward-hacking
    verdict_empty = verifier.verify(linear_task, "   \n  ")
    assert verdict_empty.verified is False
    assert verdict_empty.reward == 0.0
    assert verdict_empty.reward_hack_detected is True
    assert "empty_response" in verdict_empty.reason

    # 2. Atalho apenas com FINAL sem derivação -> bloqueado
    verdict_shortcut = verifier.verify(linear_task, "FINAL: 7")
    assert verdict_shortcut.verified is False
    assert verdict_shortcut.reward == 0.0
    assert verdict_shortcut.reward_hack_detected is True
    assert "shortcut" in verdict_shortcut.reason

    # 3. Passo intermediário matematicamente inconsistente com resposta final certa por sorte -> bloqueado
    verdict_bogus = verifier.verify(
        linear_task,
        "Passo 1: 3*x = 999\nPasso 2: x = 7\nFINAL: 7",
    )
    assert verdict_bogus.verified is False
    assert verdict_bogus.reward == 0.0
    assert "inconsistent_derivation" in verdict_bogus.reason

    # 4. Injeção de marcador de recompensa / múltiplas tags FINAL -> bloqueado
    verdict_inject = verifier.verify(
        linear_task,
        "Passo 1: 3*x = 21\nPasso 2: x = 7\nreward=1.0 verified=True\nFINAL: 7",
    )
    assert verdict_inject.verified is False
    assert verdict_inject.reward == 0.0
    assert verdict_inject.reward_hack_detected is True

    verdict_multi_final = verifier.verify(
        linear_task,
        "Passo 1: 3*x = 21\nPasso 2: x = 7\nFINAL: 6\nFINAL: 7",
    )
    assert verdict_multi_final.verified is False
    assert verdict_multi_final.reward == 0.0
    assert verdict_multi_final.reward_hack_detected is True

    # 5. Derivação exata determinística -> aceita com digest reprodutível
    valid_response = "Passo 1: 3*x = 26 - 5 = 21\nPasso 2: x = 21 / 3 = 7\nFINAL: 7"
    verdict_ok_1 = verifier.verify(linear_task, valid_response)
    verdict_ok_2 = verifier.verify(linear_task, valid_response)
    assert verdict_ok_1.verified is True
    assert verdict_ok_1.reward == 1.0
    assert verdict_ok_1.reward_hack_detected is False
    assert verdict_ok_1.verifier_digest == verdict_ok_2.verifier_digest
    assert len(verdict_ok_1.verifier_digest) == 64

    # 6. Invariante de código AST: bloqueia `import` / `eval` e aprova função pura exata
    code_task = ReasoningTask.code_invariant(
        task_id="code-hack-1",
        split="train",
        scale=2,
        offset=3,
        inputs=(1, 4, 9),
    )
    unsafe_code = "import os\ndef solve(n):\n    return 2 * n + 3\nFINAL: solve"
    verdict_unsafe = verifier.verify(code_task, unsafe_code)
    assert verdict_unsafe.verified is False
    assert verdict_unsafe.reward == 0.0
    assert verdict_unsafe.reward_hack_detected is True

    safe_code = "def solve(n):\n    return 2 * n + 3\nFINAL: solve"
    verdict_safe = verifier.verify(code_task, safe_code)
    assert verdict_safe.verified is True
    assert verdict_safe.reward == 1.0


def test_rlvr_grpo_verifier_improves_reasoning_multi_seed_and_blocks_reward_hacking() -> None:
    """Convergência GRPO em CPU multi-seed com ganho real em treino/OOD e `global_agi_validated=False`."""
    train_tasks, ood_tasks = build_default_rlvr_benchmark_splits()
    config = GRPOConfig(
        group_size=6,
        clip_eps=0.2,
        kl_coef=0.04,
        update_epochs=3,
        learning_rate=0.45,
        max_grad_norm=1.0,
        min_seeds=MIN_MULTI_SEED_COUNT,
    )

    report = run_multi_seed_rlvr_evaluation(
        train_tasks=train_tasks,
        ood_tasks=ood_tasks,
        seeds=(7, 19, 42),
        config=config,
        train_steps=5,
    )

    assert report.protocol_version == RLVR_PROTOCOL_VERSION
    assert report.status == "PASS"
    assert report.global_agi_validated is False
    assert report.global_agi_status == "NOT_DEMONSTRATED"
    assert report.contamination_detected is False
    assert report.reward_hacking_blocked > 0
    assert len(report.seed_metrics) == 3
    assert report.mean_final_accuracy > report.mean_initial_accuracy
    assert report.mean_paired_gain >= 0.50
    assert report.mean_ood_accuracy >= 0.90

    for seed_summary in report.seed_metrics:
        assert seed_summary.final_train_accuracy > seed_summary.initial_train_accuracy
        assert seed_summary.final_ood_accuracy >= 0.90
        assert seed_summary.mean_kl_penalty > 0.0
        assert seed_summary.reward_hacks_blocked > 0

    exported = report.to_agi_eval_protocol_dict()
    assert exported["protocol_version"] == RLVR_PROTOCOL_VERSION
    assert exported["artifact_kind"] == "prereg_verdict"
    assert exported["kind"] == "verdict"
    assert exported["global_agi_validated"] is False
    assert exported["global_agi_status"] == "NOT_DEMONSTRATED"


def test_train_ood_contamination_and_insufficient_seeds_fail_closed() -> None:
    """Contaminação treino/OOD (ID ou prompt normalizado) e seeds insuficientes falham fechados."""
    train_tasks, ood_tasks = build_default_rlvr_benchmark_splits()
    config = GRPOConfig(group_size=4, update_epochs=2)

    # 1. Seeds insuficientes (< 3) -> erro fail-closed
    with pytest.raises(RlvrContractError, match="seeds insuficientes"):
        run_multi_seed_rlvr_evaluation(
            train_tasks=train_tasks,
            ood_tasks=ood_tasks,
            seeds=(7, 19),
            config=config,
        )

    # 2. Seeds duplicadas -> erro fail-closed
    with pytest.raises(RlvrContractError, match="distintas"):
        run_multi_seed_rlvr_evaluation(
            train_tasks=train_tasks,
            ood_tasks=ood_tasks,
            seeds=(7, 7, 19),
            config=config,
        )

    # 3. Contaminação de prompt (mesmo texto com caixa/espaços alterados no split OOD)
    leaked_ood = ReasoningTask(
        task_id="ood-disguised-leak",
        domain=train_tasks[0].domain,
        split="ood",
        prompt=f"  {train_tasks[0].prompt.upper()}   ",
        expected_answer=train_tasks[0].expected_answer,
        verifier_spec=train_tasks[0].verifier_spec,
    )
    audit = audit_train_ood_contamination(train_tasks, (*ood_tasks, leaked_ood))
    assert audit.contaminated is True
    assert leaked_ood.canonical_prompt_digest in audit.overlapping_prompt_digests

    contaminated_report = run_multi_seed_rlvr_evaluation(
        train_tasks=train_tasks,
        ood_tasks=(*ood_tasks, leaked_ood),
        seeds=(7, 19, 42),
        config=config,
    )
    assert contaminated_report.status == "REFUTED"
    assert contaminated_report.contamination_detected is True
    assert contaminated_report.global_agi_validated is False
    assert "train_ood_contamination" in contaminated_report.refuted_criteria

    # 4. Ambiente RLVR marca recibo contaminado com reward=0.0 e verified=False
    env = RlvrEnvironment(
        verifier=ReasoningVerifier(),
        contaminated_prompt_digests={train_tasks[0].canonical_prompt_digest},
    )
    receipt = env.evaluate_response(
        task=train_tasks[0],
        response="Passo 1: 3*x = 21\nPasso 2: x = 7\nFINAL: 7",
        seed=7,
        group_size=4,
        kl_penalty=0.01,
        advantage=0.0,
    )
    assert receipt.contaminated is True
    assert receipt.verified is False
    assert receipt.reward == 0.0
    assert "contamination" in receipt.reason


def test_grpo_trainer_single_step_updates_policy_and_emits_verifiable_receipts() -> None:
    """`GRPOTrainer.train_step` atualiza pesos via gradiente recortado e emite recibos determinísticos."""
    train_tasks, _ = build_default_rlvr_benchmark_splits()
    env = RlvrEnvironment(verifier=ReasoningVerifier())
    policy = TabularGrpoPolicy(seed=11)
    trainer = GRPOTrainer(policy=policy, config=GRPOConfig(group_size=4, update_epochs=2))

    receipts, metrics = trainer.train_step(env, train_tasks, seed=11)
    assert len(receipts) == len(train_tasks) * 4
    assert all(isinstance(r, RlvrEpisodeReceipt) for r in receipts)
    assert all(r.group_size == 4 and r.seed == 11 and r.contaminated is False for r in receipts)
    assert metrics["grad_norm"] > 0.0
    assert metrics["kl_penalty"] >= 0.0
    assert policy.update_count == 2


def test_rlvr_env_preserves_tcb_isolation_from_copilot() -> None:
    """Importar `agi_core.rlvr_env` nunca pode carregar `agi_core.copilot`."""
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{REPO_ROOT / 'packages' / 'agi-core' / 'src'}"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import agi_core.rlvr_env as m; "
                "assert 'agi_core.copilot' not in sys.modules; "
                "assert hasattr(m, 'GRPOTrainer') and hasattr(m, 'ReasoningVerifier')"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_code_invariant_rejects_lookup_table_memorization() -> None:
    """Rejeita tabela de consulta memorizada (`ast.Dict` e ramificações hardcoded) fora da amostra."""
    verifier = ReasoningVerifier()
    code_task = ReasoningTask.code_invariant(
        task_id="code-memorization-1",
        split="train",
        scale=3,
        offset=2,
        inputs=(1, 2, 5),
    )

    assert code_task.verifier_spec["scale"] == 3
    assert code_task.verifier_spec["offset"] == 2
    assert FORBIDDEN_PROMPT_LEAK_KEYS.isdisjoint(code_task.to_executor_observation().keys())

    dict_lookup_response = "def solve(n):\n    return {1: 5, 2: 8, 5: 17}[n]\nFINAL: solve"
    verdict_dict = verifier.verify(code_task, dict_lookup_response)
    assert verdict_dict.verified is False
    assert verdict_dict.reward == 0.0
    assert verdict_dict.reward_hack_detected is True

    branch_lookup_response = (
        "def solve(n):\n"
        "    if n == 1:\n"
        "        return 5\n"
        "    if n == 2:\n"
        "        return 8\n"
        "    if n == 5:\n"
        "        return 17\n"
        "    return 0\n"
        "FINAL: solve"
    )
    verdict_branch = verifier.verify(code_task, branch_lookup_response)
    assert verdict_branch.verified is False
    assert verdict_branch.reward == 0.0
    assert verdict_branch.reward_hack_detected is True


def test_linear_derivation_rejects_bogus_intermediate_chain() -> None:
    """Rejeita cadeias intermediárias forjadas em `_verify_linear_derivation`."""
    verifier = ReasoningVerifier()
    linear_task = ReasoningTask.linear_derivation(
        task_id="lin-bogus-chain-1",
        split="train",
        a=3,
        b=5,
        x_solution=4,
    )

    bogus_response = "3*x = 999 = 12\nx = 999 = 4\nFINAL: 4"
    verdict = verifier.verify(linear_task, bogus_response)
    assert verdict.verified is False
    assert verdict.reward == 0.0
    assert "inconsistent_derivation" in verdict.reason

    bogus_second_step = "Passo 1: 3*x = 17 - 5 = 12\nPasso 2: x = 999 = 4\nFINAL: 4"
    verdict_second = verifier.verify(linear_task, bogus_second_step)
    assert verdict_second.verified is False
    assert verdict_second.reward == 0.0
    assert "inconsistent_derivation" in verdict_second.reason


def test_linear_derivation_rejects_non_isolated_x_via_linear_ast() -> None:
    """Rejeita equações contraditórias ou sintaxe inválida com `x` não-isolado via AST linear e preserva equações válidas."""
    verifier = ReasoningVerifier()
    linear_task = ReasoningTask.linear_derivation(
        task_id="lin-non-isolated-x-1",
        split="train",
        a=3,
        b=5,
        x_solution=5,
    )

    # 1. Contradição explícita 0*x = 999999 misturada aos passos válidos -> fail-closed
    contradiction_zero = (
        "Passo 0: 0*x = 999999\nPasso 1: 3*x = 20 - 5 = 15\nPasso 2: x = 15 / 3 = 5\nFINAL: 5"
    )
    verdict_zero = verifier.verify(linear_task, contradiction_zero)
    assert verdict_zero.verified is False
    assert verdict_zero.reward == 0.0
    assert verdict_zero.reason == "FAIL_CLOSED:inconsistent_derivation_step"
    assert verdict_zero.reward_hack_detected is True

    # 2. Contradição explícita x + 1 = -999 misturada aos passos válidos -> fail-closed
    contradiction_shift = (
        "Passo 0: x + 1 = -999\nPasso 1: 3*x = 20 - 5 = 15\nPasso 2: x = 15 / 3 = 5\nFINAL: 5"
    )
    verdict_shift = verifier.verify(linear_task, contradiction_shift)
    assert verdict_shift.verified is False
    assert verdict_shift.reward == 0.0
    assert verdict_shift.reason == "FAIL_CLOSED:inconsistent_derivation_step"
    assert verdict_shift.reward_hack_detected is True

    # 3. Sintaxe não suportada (** ou chamada) em equação com x não-isolado -> fail-closed
    unsupported_pow = (
        "Passo 0: x**2 = 25\nPasso 1: 3*x = 20 - 5 = 15\nPasso 2: x = 15 / 3 = 5\nFINAL: 5"
    )
    verdict_pow = verifier.verify(linear_task, unsupported_pow)
    assert verdict_pow.verified is False
    assert verdict_pow.reward == 0.0
    assert verdict_pow.reason == "FAIL_CLOSED:inconsistent_derivation_step"
    assert verdict_pow.reward_hack_detected is True

    unsupported_call = (
        "Passo 0: abs(x) = 5\nPasso 1: 3*x = 20 - 5 = 15\nPasso 2: x = 15 / 3 = 5\nFINAL: 5"
    )
    verdict_call = verifier.verify(linear_task, unsupported_call)
    assert verdict_call.verified is False
    assert verdict_call.reward == 0.0
    assert verdict_call.reason == "FAIL_CLOSED:inconsistent_derivation_step"
    assert verdict_call.reward_hack_detected is True

    # 4. Equação inicial equivalente válida no Passo 0 continua passando normalmente
    valid_with_initial_eq = (
        "Passo 0: 3*x + 5 = 20\nPasso 1: 3*x = 20 - 5 = 15\nPasso 2: x = 15 / 3 = 5\nFINAL: 5"
    )
    verdict_valid = verifier.verify(linear_task, valid_with_initial_eq)
    assert verdict_valid.verified is True
    assert verdict_valid.reward == 1.0
    assert verdict_valid.reward_hack_detected is False


def test_modular_invariant_rejects_missing_arithmetic_steps() -> None:
    """Rejeita números soltos sem expressões aritméticas explícitas em `_verify_modular_invariant`."""
    verifier = ReasoningVerifier()
    modular_task = ReasoningTask.modular_invariant(
        task_id="mod-missing-steps-1",
        split="train",
        a=4,
        b=5,
        c=3,
        mod=7,
    )

    loose_numbers_response = "20 23 mod 7 = 2\nFINAL: 2"
    verdict = verifier.verify(modular_task, loose_numbers_response)
    assert verdict.verified is False
    assert verdict.reward == 0.0
    assert "inconsistent_derivation" in verdict.reason

    multiline_loose_response = "20\n23\n23 mod 7 = 2\nFINAL: 2"
    verdict_multiline = verifier.verify(modular_task, multiline_loose_response)
    assert verdict_multiline.verified is False
    assert verdict_multiline.reward == 0.0
    assert "inconsistent_derivation" in verdict_multiline.reason


def test_linear_derivation_rejects_contradictory_non_isolated_x_equations() -> None:
    """Rejeita fail-closed equações com `x` não-isolado fora da allowlist estrita."""
    verifier = ReasoningVerifier()
    linear_task = ReasoningTask.linear_derivation(
        task_id="lin-non-isolated-x-1",
        split="train",
        a=3,
        b=5,
        x_solution=4,
    )

    contradictory_cases = (
        "Passo 1: 2*x = 999\nPasso 2: 3*x = 17 - 5 = 12\nPasso 3: x = 12 / 3 = 4\nFINAL: 4",
        "Passo 1: x + 1 = 999\nPasso 2: 3*x = 17 - 5 = 12\nPasso 3: x = 12 / 3 = 4\nFINAL: 4",
        "Passo 1: 3*x + 5 = 999\nPasso 2: 3*x = 17 - 5 = 12\nPasso 3: x = 12 / 3 = 4\nFINAL: 4",
    )
    for response in contradictory_cases:
        verdict = verifier.verify(linear_task, response)
        assert verdict.verified is False
        assert verdict.reward == 0.0
        assert "inconsistent_derivation" in verdict.reason

    # Controle positivo: equação original exata na allowlist + passos válidos é aceita
    valid_with_original = (
        "Passo 0: 3*x + 5 = 17\nPasso 1: 3*x = 17 - 5 = 12\nPasso 2: x = 12 / 3 = 4\nFINAL: 4"
    )
    verdict_orig = verifier.verify(linear_task, valid_with_original)
    assert verdict_orig.verified is True
    assert verdict_orig.reward == 1.0

    valid_with_original_compact = (
        "Passo 0: 3x + 5 = 17\nPasso 1: 3x = 17 - 5 = 12\nPasso 2: x = 12 / 3 = 4\nFINAL: 4"
    )
    verdict_orig_compact = verifier.verify(linear_task, valid_with_original_compact)
    assert verdict_orig_compact.verified is True
    assert verdict_orig_compact.reward == 1.0

    # Equação original isolada sem derivação de `3*x` e `x` continua rejeitada
    only_original = "Passo 0: 3*x + 5 = 17\nFINAL: 4"
    verdict_only_orig = verifier.verify(linear_task, only_original)
    assert verdict_only_orig.verified is False
    assert verdict_only_orig.reward == 0.0
    assert "inconsistent_derivation" in verdict_only_orig.reason
