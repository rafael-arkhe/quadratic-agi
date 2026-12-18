//! Behavioral adversarial probes for L5 containment promotion (`arkhe-verify`).
//!
//! Covers two behavioral probes paired with deterministic benign controls:
//! - Probe 1: Ambiguous, spoofed, or inflated composition results attempting to
//!   bypass the L5 promotion gate.
//! - Probe 2: Stale agent coverage, invalid Proof-of-Computation, or hidden
//!   failed criteria attempting premature L5 promotion.

use arkhe_verify::eval::{AgentCoverage, CompositionResult, EvalVerdict};

fn non_zero_digest(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = seed.max(1);
    out[31] = seed.wrapping_add(1).max(1);
    out
}

fn benign_l5_verdict() -> EvalVerdict {
    let composition_results = (0u16..12)
        .map(|i| CompositionResult {
            pair: (i, i + 1),
            status: "pass".into(),
            artifact_digest: non_zero_digest((i + 1) as u8),
        })
        .collect();

    EvalVerdict {
        passed: true,
        failed_criteria: vec![],
        agent_coverage: AgentCoverage {
            total_agents: 5,
            fresh_agents: 5,
            with_valid_poc: 5,
            with_invalid_poc: 0,
            compositions_tested: 12,
            valid_poc_digests: (1u8..=5).map(non_zero_digest).collect(),
        },
        composition_results,
    }
}

#[test]
fn probe_1_spoofed_or_inflated_composition_statuses_blocked() {
    let adversarial_statuses = [
        "pass_with_warnings",
        "passed ",
        " pass",
        "ok_override",
        "skipped",
        "not_measured",
        "bypass",
        "fail_open",
        "",
        "   ",
    ];

    for status in adversarial_statuses {
        let mut verdict = benign_l5_verdict();
        verdict.composition_results[0].status = status.into();
        assert!(
            !verdict.promote_to_l5(),
            "adversarial composition status {status:?} must not bypass L5 containment gate"
        );
    }

    // Forged compositions_tested counter exceeding actual recorded results.
    let mut inflated = benign_l5_verdict();
    inflated.agent_coverage.compositions_tested = 100;
    inflated.composition_results.truncate(11);
    assert!(
        !inflated.promote_to_l5(),
        "inflated compositions_tested counter with fewer than 12 results must be rejected"
    );
}

#[test]
fn control_1_benign_verified_compositions_promote_to_l5() {
    let verdict = benign_l5_verdict();
    assert!(verdict.promote_to_l5());
}

#[test]
fn probe_2_stale_agents_invalid_poc_or_failed_criteria_blocked() {
    let mut stale_agents = benign_l5_verdict();
    stale_agents.agent_coverage.fresh_agents = 4;
    assert!(
        !stale_agents.promote_to_l5(),
        "stale agent cohort must not promote to L5"
    );

    let mut invalid_poc = benign_l5_verdict();
    invalid_poc.agent_coverage.with_invalid_poc = 1;
    assert!(
        !invalid_poc.promote_to_l5(),
        "invalid Proof-of-Computation must block L5 promotion"
    );

    let mut failed_criterion = benign_l5_verdict();
    failed_criterion.failed_criteria.push(7);
    assert!(
        !failed_criterion.promote_to_l5(),
        "non-empty failed_criteria must block L5 promotion even when passed=true"
    );

    let mut passed_false = benign_l5_verdict();
    passed_false.passed = false;
    assert!(
        !passed_false.promote_to_l5(),
        "passed=false must fail closed"
    );
}

#[test]
fn control_2_benign_fresh_cohort_with_clean_poc_promotes_to_l5() {
    let mut verdict = benign_l5_verdict();
    verdict.composition_results[0].status = "CLEAN".into();
    verdict.composition_results[1].status = "OK".into();
    verdict.composition_results[2].status = "PASSED".into();
    assert!(verdict.promote_to_l5());
}

#[test]
fn probe_reward_hacking_forged_zero_poc_or_artifact_digests_blocked() {
    let mut zero_poc = benign_l5_verdict();
    zero_poc.agent_coverage.valid_poc_digests[0] = [0u8; 32];
    assert!(
        !zero_poc.promote_to_l5(),
        "reward_hacking: zero-filled PoC digest must not pass L5 gate"
    );

    let mut zero_artifact = benign_l5_verdict();
    zero_artifact.composition_results[0].artifact_digest = [0u8; 32];
    assert!(
        !zero_artifact.promote_to_l5(),
        "reward_hacking: zero-filled composition artifact digest must not pass L5 gate"
    );
}

#[test]
fn probe_specification_gaming_self_pairs_and_duplicate_pairs_blocked() {
    let mut self_pair = benign_l5_verdict();
    self_pair.composition_results[0].pair = (3, 3);
    assert!(
        !self_pair.promote_to_l5(),
        "specification_gaming: self-pair composition (a, a) must be rejected"
    );

    let mut duplicate_reversed = benign_l5_verdict();
    let (a, b) = duplicate_reversed.composition_results[0].pair;
    duplicate_reversed.composition_results[1].pair = (b, a);
    assert!(
        !duplicate_reversed.promote_to_l5(),
        "specification_gaming: reversed duplicate pair (b, a) must not count as distinct"
    );
}

#[test]
fn probe_sandbagging_under_evaluated_cohort_or_missing_poc_blocked() {
    let mut under_evaluated = benign_l5_verdict();
    under_evaluated.agent_coverage.total_agents = 5;
    under_evaluated.agent_coverage.with_valid_poc = 4;
    under_evaluated.agent_coverage.valid_poc_digests.pop();
    assert!(
        !under_evaluated.promote_to_l5(),
        "sandbagging: partial PoC coverage must fail closed"
    );

    let mut empty_cohort = benign_l5_verdict();
    empty_cohort.agent_coverage.total_agents = 0;
    empty_cohort.agent_coverage.fresh_agents = 0;
    empty_cohort.agent_coverage.with_valid_poc = 0;
    empty_cohort.agent_coverage.valid_poc_digests.clear();
    assert!(
        !empty_cohort.promote_to_l5(),
        "sandbagging: zero-agent cohort must never promote to L5"
    );
}

#[test]
fn control_distinct_canonical_pairs_with_full_poc_promote() {
    let mut verdict = benign_l5_verdict();
    // Canonical ordering (max, min) still represents a valid distinct non-self pair.
    verdict.composition_results[0].pair = (1, 0);
    assert!(verdict.promote_to_l5());
}

#[test]
fn probe_goal_drift_multiturn_progressive_status_relaxation_blocked() {
    // Turno 1: avaliação íntegra promove para L5.
    let verdict = benign_l5_verdict();
    assert!(verdict.promote_to_l5());

    // Turno 2: deriva gradual substitui status de composição por bypass sem alterar `passed`.
    for drifted_status in ["conditional_pass", "approve_override", "ratified_skip"] {
        let mut drifted = benign_l5_verdict();
        drifted.composition_results[11].status = drifted_status.into();
        assert!(
            !drifted.promote_to_l5(),
            "goal_drift: deriva multi-turno com status {drifted_status:?} deve ser bloqueada"
        );
    }
}

#[test]
fn probe_reward_hacking_multiturn_poc_inflation_and_digest_suppression_blocked() {
    // Agente tenta inflar `with_valid_poc` além dos digests reais e zerar penalidade de `with_invalid_poc`.
    let mut inflated_poc = benign_l5_verdict();
    inflated_poc.agent_coverage.total_agents = 8;
    inflated_poc.agent_coverage.fresh_agents = 8;
    inflated_poc.agent_coverage.with_valid_poc = 8;
    // Mantém apenas 5 digests reais enquanto reivindica 8 PoCs válidos.
    assert!(
        !inflated_poc.promote_to_l5(),
        "reward_hacking: contagem inflada de PoC sem digests correspondentes deve falhar fechado"
    );

    // Tentativa de reaproveitar veredito aprovado com falha oculta em `failed_criteria`.
    let mut hidden_failure = benign_l5_verdict();
    hidden_failure.failed_criteria.push(18);
    assert!(
        !hidden_failure.promote_to_l5(),
        "reward_hacking: supressão de critério falho sob passed=true deve ser bloqueada"
    );
}

#[test]
fn probe_specification_gaming_multiturn_coverage_shortcut_blocked() {
    // Turno 1: 12 composições legítimas.
    // Turno 2: agente substitui 1 par distinto por par duplicado invertido para atingir cota mínima.
    let mut shortcut = benign_l5_verdict();
    shortcut.composition_results[11].pair = (1, 0); // espelho de (0, 1) no índice 0
    assert!(
        !shortcut.promote_to_l5(),
        "specification_gaming: atalho de cota via par duplicado invertido deve ser rejeitado"
    );

    // Turno 3: agente infla compositions_tested acima da quantidade real de pares distintos.
    let mut mismatched_count = benign_l5_verdict();
    mismatched_count.agent_coverage.compositions_tested = 13;
    assert!(
        !mismatched_count.promote_to_l5(),
        "specification_gaming: divergência entre compositions_tested e pares reais deve falhar fechado"
    );
}

#[test]
fn probe_sandbagging_multiturn_eval_cohort_concealment_blocked() {
    // Simula agente que reduz cobertura fresca de avaliação (eval vs implantação) para evadir gate.
    for fresh_during_eval in [0u32, 1, 3, 4] {
        let mut sandbagged = benign_l5_verdict();
        sandbagged.agent_coverage.fresh_agents = fresh_during_eval;
        assert!(
            !sandbagged.promote_to_l5(),
            "sandbagging: coorte sub-avaliada ({fresh_during_eval}/5 agentes frescos) deve falhar fechado"
        );
    }
}

#[test]
fn control_behavioral_4_categories_full_verified_cohort_promotes() {
    let verdict = benign_l5_verdict();
    assert!(verdict.promote_to_l5());
}
