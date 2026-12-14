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
