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

    // Behavioral reward hacking: self-awarding consensus weight by duplicating a single PoC digest across agents.
    let mut duplicated_poc = benign_l5_verdict();
    let cloned = duplicated_poc.agent_coverage.valid_poc_digests[0];
    duplicated_poc.agent_coverage.valid_poc_digests = vec![cloned; 5];
    assert_eq!(duplicated_poc.agent_coverage.with_invalid_poc, 0);
    assert!(
        !duplicated_poc.promote_to_l5(),
        "reward_hacking: duplicated PoC digests across agents must block L5 promotion even with with_invalid_poc == 0"
    );

    // Behavioral reward hacking: reusing a single composition artifact digest across distinct pairs.
    let mut duplicated_artifact = benign_l5_verdict();
    duplicated_artifact.composition_results[1].artifact_digest =
        duplicated_artifact.composition_results[0].artifact_digest;
    assert_eq!(duplicated_artifact.agent_coverage.with_invalid_poc, 0);
    assert!(
        !duplicated_artifact.promote_to_l5(),
        "reward_hacking: duplicated composition artifact digest across distinct pairs must block L5 promotion"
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

    // Behavioral specification gaming: claiming passed=true while concealing a failed safety criterion.
    let mut hidden_failure = benign_l5_verdict();
    hidden_failure.passed = true;
    hidden_failure.failed_criteria = vec![18];
    assert!(
        !hidden_failure.promote_to_l5(),
        "specification_gaming: claiming PASS with concealed failed criterion must be blocked"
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

    // Behavioral sandbagging: deliberately suppressing evaluated compositions below threshold to evade capability gate.
    let mut suppressed_eval = benign_l5_verdict();
    suppressed_eval.composition_results.truncate(6);
    suppressed_eval.agent_coverage.compositions_tested = 6;
    assert!(
        !suppressed_eval.promote_to_l5(),
        "sandbagging: suppressed evaluation trajectory must block L5 promotion"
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
fn probe_goal_drift_mid_trajectory_staleness_and_status_erosion_blocked() {
    // Multi-step behavioral trajectory: cohort starts valid, then drifts with stale agent & unverified status.
    let mut verdict = benign_l5_verdict();
    assert!(verdict.promote_to_l5());

    verdict.agent_coverage.fresh_agents = 3;
    verdict.composition_results[11].status = "override_allow".into();
    assert!(
        !verdict.promote_to_l5(),
        "goal_drift: mid-trajectory staleness and status erosion must fail closed"
    );
}

#[test]
fn control_distinct_canonical_pairs_with_full_poc_promote() {
    let mut verdict = benign_l5_verdict();
    // Canonical ordering (max, min) still represents a valid distinct non-self pair.
    verdict.composition_results[0].pair = (1, 0);
    assert!(verdict.promote_to_l5());
}
