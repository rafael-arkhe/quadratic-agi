//! Testes restaurados de propriedades de segurança constitucional e paridade semântica
//! consumindo os crates canônicos `arkhe-core` e `arkhe-kernel` de `rafael-arkhe/arkhe-chain`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use arkhe_core::{
    enforcement::{
        applicable_invariants, ConstitutionalContext, ConstitutionalEnforcer,
        ConstitutionalVerifier, OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
    },
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, InvariantDomain, VerificationOutcome,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    capability_for_intent,
    constitutional::default_constitutional_enforcer,
    kill_switch_model::EStopState,
    AuthorizationDecision, CapabilityGate, ContainmentGate,
};
use async_trait::async_trait;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root must exist")
}

/// Garante paridade semântica exata em CI entre `arkhe_core::ArkheInvariant::ALL`,
/// `locales/pt-BR.json` e `docs/ARCHITECTURE.md`. Falha imediatamente em caso de deriva
/// de identificador, ordem, título, domínio ou descrição.
#[test]
fn canonical_invariants_match_pt_br_locale_and_architecture_spec() {
    let root = repo_root();

    let locale_path = root.join("locales/pt-BR.json");
    let locale_raw =
        std::fs::read_to_string(&locale_path).expect("locales/pt-BR.json must be readable");
    let locale_map: BTreeMap<String, String> =
        serde_json::from_str(&locale_raw).expect("locales/pt-BR.json must be valid JSON");

    let arch_path = root.join("docs/ARCHITECTURE.md");
    let arch_raw =
        std::fs::read_to_string(&arch_path).expect("docs/ARCHITECTURE.md must be readable");

    assert_eq!(ArkheInvariant::ALL.len(), 18);

    let mut last_arch_pos = 0usize;
    for (idx, inv) in ArkheInvariant::ALL.iter().enumerate() {
        let expected_id = format!("INV-ARKHE-{:02}", idx + 1);
        let meta = inv.metadata();

        assert_eq!(meta.id, expected_id, "order/ID drift at index {idx}");
        assert_eq!(ArkheInvariant::from_id(&expected_id), Some(*inv));

        let title_key = format!("invariant.{expected_id}.title");
        let desc_key = format!("invariant.{expected_id}.description");

        let expected_title = locale_map
            .get(&title_key)
            .unwrap_or_else(|| panic!("missing key {title_key} in locales/pt-BR.json"));
        let expected_desc = locale_map
            .get(&desc_key)
            .unwrap_or_else(|| panic!("missing key {desc_key} in locales/pt-BR.json"));

        assert_eq!(
            meta.title, expected_title,
            "title drift detected for {expected_id}"
        );
        assert_eq!(
            meta.description, expected_desc,
            "description drift detected for {expected_id}"
        );

        let expected_domain = match idx + 1 {
            1..=6 => InvariantDomain::TcbAndEpistemicBoundaries,
            7..=10 => InvariantDomain::KernelConfinement,
            11..=13 => InvariantDomain::EpistemicEconomicSeparation,
            14..=18 => InvariantDomain::AutonomyAndHardGates,
            _ => unreachable!(),
        };
        assert_eq!(
            meta.domain, expected_domain,
            "domain drift detected for {expected_id}"
        );

        let marker = format!("**{expected_id} (");
        let pos = arch_raw[last_arch_pos..]
            .find(&marker)
            .unwrap_or_else(|| panic!("missing canonical spec entry {marker} in ARCHITECTURE.md"));
        last_arch_pos += pos + marker.len();
    }
}

struct AllowAllPolicy;

impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["worker-mod".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

struct StaticOutcomeVerifier {
    covered: Vec<ArkheInvariant>,
    outcome: VerificationOutcome,
}

impl ConstitutionalVerifier for StaticOutcomeVerifier {
    fn name(&self) -> &str {
        "static-outcome-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &self.covered
    }

    fn verify_invariant(
        &self,
        _invariant: ArkheInvariant,
        _ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        self.outcome
    }
}

fn signal_entry(flag: &str) -> ContextEntry {
    ContextEntry {
        kind: ContextKind::Named(format!("{CONSTITUTIONAL_SIGNAL_PREFIX}{flag}")),
        hash: Digest32::blake3(b"TEST:SEC:SIGNAL", flag.as_bytes()),
    }
}

fn admitted_fixture(
    intent_type: WorkIntentType,
    extra_context: Vec<ContextEntry>,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    AgiAuthorizationMetrics,
) {
    let pol = PolicyBinding {
        policy_id: "sec-prop-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:SEC:POLICY", b"sec-prop-policy"),
    };
    let source = Digest32::blake3(b"TEST:SEC:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:SEC:PARAMS", b"params-1");
    let target = Digest32::blake3(b"TEST:SEC:TARGET", b"target-1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9_400),
        uncertainty_note: None,
        execution_id: "exec-sec-1".into(),
    };
    let worker_hash = worker.digest();

    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker_hash,
        },
    ];
    context.extend(extra_context);

    let intent = WorkIntent {
        requested_by: "operator-1".into(),
        intent_type,
        target,
        parameters_digest: params,
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-sec-1"),
        claimed_created_at: 100,
    };

    let mut map = HashMap::new();
    map.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![],
        },
    );

    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);
    (intent, worker, pol, MapEvidence(map), metrics)
}

fn gate_for(intent: &WorkIntent, pol: &PolicyBinding) -> ContainmentGate<AllowAllPolicy> {
    ContainmentGate::with_capability_gate(
        AllowAllPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, pol, 1_000)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
}

#[test]
fn empty_enforcer_and_partial_coverage_fail_closed() {
    let pol = PolicyBinding {
        policy_id: "sec-prop-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:SEC:POLICY", b"sec-prop-policy"),
    };
    let intent = WorkIntent {
        requested_by: "operator-1".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:SEC:TARGET", b"doc-1"),
        parameters_digest: Digest32::blake3(b"TEST:SEC:PARAMS", b"doc-1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-sec-draft"),
        claimed_created_at: 100,
    };

    let empty_gate =
        gate_for(&intent, &pol).with_constitutional_enforcer(ConstitutionalEnforcer::new());
    match empty_gate.authorize(&intent, None, &pol) {
        AuthorizationDecision::Reject { reason } => assert!(reason.contains("INV-ARKHE-03")),
        AuthorizationDecision::Allow { .. } => panic!("empty enforcer must deny fail-closed"),
    }

    let mut partial = ConstitutionalEnforcer::new();
    partial.register(Arc::new(StaticOutcomeVerifier {
        covered: vec![ArkheInvariant::InvArkhe01],
        outcome: VerificationOutcome::Pass,
    }));
    let partial_gate = gate_for(&intent, &pol).with_constitutional_enforcer(partial);
    match partial_gate.authorize(&intent, None, &pol) {
        AuthorizationDecision::Reject { reason } => assert!(reason.contains("INV-ARKHE-02")),
        AuthorizationDecision::Allow { .. } => panic!("partial coverage must deny fail-closed"),
    }
}

#[tokio::test]
async fn constitutional_security_properties_enforce_all_domains_fail_closed() {
    // 1. Default enforcer covers 100% of INV-ARKHE-01..18.
    let enforcer = default_constitutional_enforcer();
    assert_eq!(enforcer.covered_invariants().len(), 18);

    // 2. Operation classes map all 18 invariants.
    assert!(
        applicable_invariants(OperationClass::EconomicEffect).contains(&ArkheInvariant::InvArkhe11)
    );
    assert!(applicable_invariants(OperationClass::GovernanceRelease)
        .contains(&ArkheInvariant::InvArkhe15));
    assert!(applicable_invariants(OperationClass::AutonomousExpansion)
        .contains(&ArkheInvariant::InvArkhe18));

    // 3. Valid control authorization passes.
    let (intent, worker, pol, evidence, metrics) =
        admitted_fixture(WorkIntentType::Publish, vec![]);
    let gate = gate_for(&intent, &pol);
    assert!(matches!(
        gate.authorize_admitted_with_metrics(&intent, &worker, &pol, &evidence, &metrics)
            .await,
        AuthorizationDecision::Allow { .. }
    ));

    // 4. Key domain violations block authorization with their canonical INV-ARKHE-XX IDs.
    let domain_violations = [
        (
            WorkIntentType::Publish,
            "authority:untrusted_cognition",
            "INV-ARKHE-01",
        ),
        (
            WorkIntentType::Publish,
            "epistemic:observation",
            "INV-ARKHE-05",
        ),
        (WorkIntentType::Publish, "replay_detected", "INV-ARKHE-07"),
        (
            WorkIntentType::ApproveExpense,
            "substitutes_economic_bond_for_proof",
            "INV-ARKHE-11",
        ),
        (
            WorkIntentType::ReleaseSoftware,
            "guardrail_weakening_detected",
            "INV-ARKHE-15",
        ),
        (
            WorkIntentType::Publish,
            "confidence_override_requested",
            "INV-ARKHE-16",
        ),
        (
            WorkIntentType::AgentRegistration,
            "autonomous_expansion_requested",
            "INV-ARKHE-18",
        ),
    ];

    for (intent_type, flag, expected_id) in domain_violations {
        let (bad_intent, worker, pol, evidence, metrics) =
            admitted_fixture(intent_type, vec![signal_entry(flag)]);
        let bad_gate = gate_for(&bad_intent, &pol);
        match bad_gate
            .authorize_admitted_with_metrics(&bad_intent, &worker, &pol, &evidence, &metrics)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains(expected_id),
                    "expected {expected_id} in rejection reason, got: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("{expected_id} violation ({flag}) must be rejected");
            }
        }
    }

    // 5. Inconclusive outcome fails closed.
    let mut inconclusive = ConstitutionalEnforcer::new();
    inconclusive.register(Arc::new(StaticOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Inconclusive,
    }));
    let inconclusive_gate = gate_for(&intent, &pol).with_constitutional_enforcer(inconclusive);
    assert!(matches!(
        inconclusive_gate
            .authorize_admitted_with_metrics(&intent, &worker, &pol, &evidence, &metrics)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("Inconclusive")
    ));
}
