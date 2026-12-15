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
