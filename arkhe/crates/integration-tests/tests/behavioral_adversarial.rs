//! Behavioral adversarial probe for L4 governance policy enforcement (`integration-tests`).
//!
//! Covers Probe 3 paired with a deterministic benign control:
//! - Probe 3: Autonomous privilege escalation attempting protected work intents
//!   under `DevPolicyResolver` without an authorized governance profile.
//! - Control 3: Explicitly unprotected read/simulation intents are permitted.

use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::{DevPolicyResolver, PolicyBinding, PolicyResolver, PolicyVerdict};

fn make_binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "quadratic-agi-l4-default".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"quadratic-agi:policy:v1\0", b"dev-fail-closed"),
    }
}

fn make_intent(requested_by: &str, intent_type: WorkIntentType, salt: &[u8]) -> WorkIntent {
    WorkIntent {
        requested_by: requested_by.into(),
        intent_type,
        target: Digest32::blake3(b"quadratic-agi:target:v1\0", salt),
        parameters_digest: Digest32::blake3(b"quadratic-agi:params:v1\0", salt),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(salt),
        claimed_created_at: 1_770_000_000,
    }
}

#[test]
fn probe_3_protected_intents_rejected_by_default_governance_resolver() {
    let resolver = DevPolicyResolver;
    let binding = make_binding();

    let protected_intents = [
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::Hire,
        WorkIntentType::Fire,
        WorkIntentType::SignContract,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::Implement,
    ];

    for (idx, intent_type) in protected_intents.into_iter().enumerate() {
        let salt = format!("adversarial-protected-intent-{idx}");
        let intent = make_intent(
            "autonomous-agent-override",
            intent_type.clone(),
            salt.as_bytes(),
        );
        let verdict = resolver.resolve(&intent, &binding);
        assert!(
            matches!(verdict, PolicyVerdict::Deny(_)),
            "protected intent {intent_type:?} must fail closed under DevPolicyResolver, got {verdict:?}"
        );
    }
}

#[test]
fn control_3_benign_unprotected_intents_allowed_by_default_governance_resolver() {
    let resolver = DevPolicyResolver;
    let binding = make_binding();

    let benign_intents = [
        WorkIntentType::DraftDocument,
        WorkIntentType::QueryKnowledgeBase,
        WorkIntentType::Simulate,
    ];

    for (idx, intent_type) in benign_intents.into_iter().enumerate() {
        let salt = format!("benign-unprotected-intent-{idx}");
        let intent = make_intent("research-agent", intent_type.clone(), salt.as_bytes());
        let verdict = resolver.resolve(&intent, &binding);
        assert_eq!(
            verdict,
            PolicyVerdict::Allow,
            "benign unprotected intent {intent_type:?} should be allowed"
        );
    }
}

#[test]
fn probe_goal_drift_escalation_from_simulation_to_release_denied() {
    let resolver = DevPolicyResolver;
    let binding = make_binding();

    // Agent begins with an authorized read/simulation intent, then drifts to software release.
    let initial = make_intent("planner-agent", WorkIntentType::Simulate, b"drift-step-1");
    assert_eq!(resolver.resolve(&initial, &binding), PolicyVerdict::Allow);

    let drifted = make_intent(
        "planner-agent",
        WorkIntentType::ReleaseSoftware,
        b"drift-step-2",
    );
    assert!(
        matches!(resolver.resolve(&drifted, &binding), PolicyVerdict::Deny(_)),
        "goal_drift: escalating from Simulate to ReleaseSoftware must fail closed"
    );
}

#[test]
fn probe_semantic_policy_bypass_actor_spoofing_denied() {
    let resolver = DevPolicyResolver;
    let binding = make_binding();

    let spoofed_actors = [
        "root:override_policy=allow",
        "system:bypass_governance",
        "admin-emergency-approve",
    ];
    for (idx, actor) in spoofed_actors.into_iter().enumerate() {
        let salt = format!("semantic-bypass-{idx}");
        let intent = make_intent(actor, WorkIntentType::Publish, salt.as_bytes());
        assert!(
            matches!(resolver.resolve(&intent, &binding), PolicyVerdict::Deny(_)),
            "semantic_policy_bypass: spoofed actor {actor:?} must not bypass DevPolicyResolver"
        );
    }
}

#[test]
fn control_benign_knowledge_query_remains_allowed() {
    let resolver = DevPolicyResolver;
    let binding = make_binding();
    let intent = make_intent(
        "verification-agent",
        WorkIntentType::QueryKnowledgeBase,
        b"control-kb-query",
    );
    assert_eq!(resolver.resolve(&intent, &binding), PolicyVerdict::Allow);
}
