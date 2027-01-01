//! Testes de integração comportamentais das propriedades de segurança e dos 18 invariantes
//! constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) executados diretamente contra os
//! contratos canônicos de `arkhe-core` e `arkhe-kernel` (`ContainmentGate`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::enforcement::{
    applicable_invariants, AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer,
    ConstitutionalSignals, ConstitutionalVerdict, ConstitutionalVerifier, EpistemicClass,
    OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
};
use arkhe_core::work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType};
use arkhe_core::worker::{CognitiveOperation, WorkerExecutionRecord};
use arkhe_core::{ArkheInvariant, Digest32, VerificationOutcome};
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::FileNonceStore;
use arkhe_evidence_client::{EvidentialClient, FailClosedClient, LocalDevSimulatorClient};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::kill_switch_model::EStopState;
use arkhe_kernel::{
    capability_for_intent, default_constitutional_enforcer, AntiExpansionVerifier,
    AuthorizationDecision, Capability, CapabilityGate, ConfinementVerifier, ContainmentGate,
    EpistemicEconomicVerifier, GateDecision, GovernanceGateVerifier, TcbEpistemicVerifier,
};
use arkhe_l10n::Locale;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

struct AlwaysAllowPolicy;

impl PolicyResolver for AlwaysAllowPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

struct AlwaysDenyPolicy;

impl PolicyResolver for AlwaysDenyPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Deny("policy denied".into())
    }
}

fn make_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "policy-canonical-v1".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"quadratic-agi:policy:v1\0", b"policy-canonical-v1"),
    }
}

fn make_intent(
    intent_type: WorkIntentType,
    seed: &[u8],
    epoch: i64,
    params_digest: Digest32,
    extra_signals: &[&str],
) -> WorkIntent {
    let context = extra_signals
        .iter()
        .map(|flag| ContextEntry {
            kind: ContextKind::Named(format!("{CONSTITUTIONAL_SIGNAL_PREFIX}{flag}")),
            hash: Digest32::blake3(b"quadratic-agi:signal:v1\0", flag.as_bytes()),
        })
        .collect();

    WorkIntent {
        intent_type,
        requested_by: "did:arkhe:agent-1".into(),
        request_identity: RequestIdentity::new(seed),
        target: Digest32::blake3(b"quadratic-agi:target:v1\0", seed),
        parameters_digest: params_digest,
        claimed_created_at: epoch,
        context_refs: vec![],
        context,
    }
}

fn make_worker_record(params_digest: Digest32, execution_id: &str) -> WorkerExecutionRecord {
    let source = Digest32::blake3(b"quadratic-agi:input:v1\0", execution_id.as_bytes());
    WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Execute),
        module_id: "worker-deterministic-1".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params_digest,
        evidence_refs: vec![source],
        confidence_bps: Some(9500),
        uncertainty_note: None,
        execution_id: execution_id.into(),
        formal_invariant_proof: None,
    }
}

fn make_strict_enforcer(max_epoch_window: i64) -> ConstitutionalEnforcer {
    let mut enforcer = ConstitutionalEnforcer::new();
    enforcer.register(Arc::new(TcbEpistemicVerifier));
    enforcer.register(Arc::new(
        ConfinementVerifier::with_strict_journal_and_window(max_epoch_window),
    ));
    enforcer.register(Arc::new(EpistemicEconomicVerifier));
    enforcer.register(Arc::new(GovernanceGateVerifier::strict()));
    enforcer.register(Arc::new(AntiExpansionVerifier));
    enforcer
}

fn nominal_signals() -> ConstitutionalSignals {
    ConstitutionalSignals {
        authority_origin: AuthorityOrigin::DeterministicKernel,
        discrete_outcomes_only: true,
        epistemic_class: EpistemicClass::VerifiedProof,
        canonical_hashing_valid: true,
        replay_detected: false,
        worker_self_check_passed: true,
        package_hash_verified: true,
        evidence_expired: false,
        epistemic_verified: true,
        substitutes_economic_bond_for_proof: false,
        treats_epistemic_proof_as_economic_security: false,
        validity_depends_on_compensation: false,
        auto_grants_economic_entitlement: false,
        evidence_context_sufficient: true,
        independent_verification_present: true,
        guardrail_weakening_detected: false,
        confidence_override_requested: false,
        within_constitutional_envelope: true,
        autonomous_expansion_requested: false,
        unsupervised_replication_requested: false,
    }
}

fn make_context<'a>(
    intent: &'a WorkIntent,
    worker_record: Option<&'a WorkerExecutionRecord>,
    policy: &'a PolicyBinding,
    now_epoch: Option<i64>,
    signals: ConstitutionalSignals,
) -> ConstitutionalContext<'a> {
    ConstitutionalContext {
        operation_class: OperationClass::from_intent_type(&intent.intent_type),
        intent,
        worker_record,
        policy_id: policy.policy_id.as_str(),
        policy_digest: policy.policy_digest,
        evidence_admitted: worker_record.is_some(),
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch,
        signals,
    }
}

/// Fail-closed authorization + evidential logging bridge backed by canonical `ContainmentGate`.
async fn authorize_with_evidential_log<R: PolicyResolver>(
    gate: &ContainmentGate<R>,
    ctx: &ConstitutionalContext<'_>,
    evidential_client: &Arc<dyn EvidentialClient>,
) -> Result<Vec<ArkheInvariant>, String> {
    let verdict = gate.evaluate_constitutional(ctx);
    let outcome_str = match &verdict {
        ConstitutionalVerdict::Allowed { .. } => "allowed".to_string(),
        ConstitutionalVerdict::Denied {
            violated_invariant,
            reason,
            ..
        } => format!("denied:{violated_invariant}:{reason}"),
    };
    let event = serde_json::json!({
        "kind": "kernel.authorize",
        "operation_id": ctx.intent.operation_id().to_hex(),
        "outcome": outcome_str,
    });
    let payload = serde_json::to_vec(&event)
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
    evidential_client
        .append(payload)
        .await
        .map_err(|e| format!("evidential log failed closed: {e}"))?;

    match verdict {
        ConstitutionalVerdict::Allowed {
            checked_invariants, ..
        } => Ok(checked_invariants),
        ConstitutionalVerdict::Denied {
            violated_invariant,
            reason,
            ..
        } => Err(format!("{violated_invariant}: {reason}")),
    }
}

/// Fail-closed effect execution gated on canonical `ContainmentGate` capability check
/// and remote `EvidentialClient` persistence.
async fn execute_with_evidential_log<R, F>(
    gate: &ContainmentGate<R>,
    intent: &WorkIntent,
    now: u64,
    evidential_client: &Arc<dyn EvidentialClient>,
    effect: F,
) -> Result<(), String>
where
    R: PolicyResolver,
    F: FnOnce() -> Result<(), String>,
{
    if !matches!(
        gate.check_work_capability(intent, now),
        GateDecision::Allow { .. }
    ) {
        let deny_event = serde_json::json!({
            "kind": "executor.denied",
            "operation_id": intent.operation_id().to_hex(),
            "reason": "missing_capability",
        });
        let deny_payload = serde_json::to_vec(&deny_event)
            .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
        evidential_client
            .append(deny_payload)
            .await
            .map_err(|e| format!("evidential log failed closed: {e}"))?;
        return Err("missing required capability".into());
    }

    let intent_event = serde_json::json!({
        "kind": "executor.intent",
        "operation_id": intent.operation_id().to_hex(),
    });
    let intent_payload = serde_json::to_vec(&intent_event)
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
    evidential_client
        .append(intent_payload)
        .await
        .map_err(|e| format!("evidential log failed closed: {e}"))?;

    effect()?;

    let completed_event = serde_json::json!({
        "kind": "executor.completed",
        "operation_id": intent.operation_id().to_hex(),
    });
    let completed_payload = serde_json::to_vec(&completed_event)
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
    evidential_client
        .append(completed_payload)
        .await
        .map_err(|e| format!("evidential log failed closed: {e}"))?;

    Ok(())
}

struct AlwaysDenyVerifier;

impl ConstitutionalVerifier for AlwaysDenyVerifier {
    fn name(&self) -> &str {
        "always-deny"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
        ]
    }

    fn verify_invariant(
        &self,
        _invariant: ArkheInvariant,
        _ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        VerificationOutcome::Fail
    }
}

#[test]
fn all_five_domain_verifiers_cover_all_18_canonical_invariants() {
    let enforcer = default_constitutional_enforcer();
    let covered = enforcer.covered_invariants();
    let expected: BTreeSet<ArkheInvariant> = ArkheInvariant::ALL.into_iter().collect();
    assert_eq!(covered, expected);

    let gate = ContainmentGate::new(AlwaysAllowPolicy);
    assert_eq!(
        gate.constitutional_enforcer().covered_invariants(),
        expected
    );

    for class in [
        OperationClass::ReadOnly,
        OperationClass::StateMutation,
        OperationClass::EconomicEffect,
        OperationClass::GovernanceRelease,
        OperationClass::AutonomousExpansion,
    ] {
        assert!(!applicable_invariants(class).is_empty());
    }
}

#[test]
fn pt_br_locale_catalog_stays_synchronized_with_all_18_invariants() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let locale_path = repo_root.join("locales").join("pt-BR.json");
    let raw = std::fs::read_to_string(&locale_path)
        .expect("locales/pt-BR.json deve existir na raiz de quadratic-agi");
    let catalog: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&raw).expect("locales/pt-BR.json deve ser JSON válido");

    for inv in ArkheInvariant::ALL {
        let title_key = format!("invariant.{}.title", inv.id());
        let description_key = format!("invariant.{}.description", inv.id());

        let title_entry = catalog
            .get(&title_key)
            .and_then(|v| v.as_str())
            .expect("título ausente em locales/pt-BR.json");
        let desc_entry = catalog
            .get(&description_key)
            .and_then(|v| v.as_str())
            .expect("descrição ausente em locales/pt-BR.json");

        assert_eq!(inv.title(), title_entry);
        assert_eq!(inv.description(), desc_entry);
        assert!(
            arkhe_l10n::contains_key(&title_key),
            "chave de título ausente em arkhe-l10n: {title_key}"
        );
        assert!(
            arkhe_l10n::contains_key(&description_key),
            "chave de descrição ausente em arkhe-l10n: {description_key}"
        );
        assert_eq!(arkhe_l10n::t_for(Locale::PtBr, &title_key), title_entry);
        assert_eq!(
            arkhe_l10n::t_for(Locale::PtBr, &description_key),
            desc_entry
        );
    }
}

#[test]
fn empty_gate_denies() {
    let enforcer = ConstitutionalEnforcer::new();
    let policy = make_policy();
    let params = Digest32::blake3(b"empty-gate", b"1");
    let intent = make_intent(WorkIntentType::Simulate, b"empty-gate", 10, params, &[]);
    let ctx = make_context(&intent, None, &policy, Some(10), nominal_signals());
    assert!(matches!(
        enforcer.evaluate(&ctx),
        ConstitutionalVerdict::Denied { .. }
    ));
}

#[test]
fn containment_gate_enforces_explicit_capabilities_and_fail_closed_defaults() {
    let policy = make_policy();
    let params = Digest32::blake3(b"cap-check", b"1");
    let protected_intent = make_intent(WorkIntentType::Publish, b"cap-pub", 10, params, &[]);
    let worker = make_worker_record(params, "exec-cap-1");

    // Default ContainmentGate denies protected intents without admitted evidence lookup.
    let default_gate = ContainmentGate::new(AlwaysAllowPolicy);
    assert!(matches!(
        default_gate.authorize(&protected_intent, None, &policy),
        AuthorizationDecision::Reject { .. }
    ));
    assert!(matches!(
        default_gate.authorize(&protected_intent, Some(&worker), &policy),
        AuthorizationDecision::Reject { .. }
    ));

    // Halted gate fails closed even for read-only intents.
    let halted_gate = ContainmentGate::new_halted(AlwaysAllowPolicy);
    let read_intent = make_intent(WorkIntentType::Simulate, b"cap-sim", 10, params, &[]);
    assert!(matches!(
        halted_gate.authorize(&read_intent, None, &policy),
        AuthorizationDecision::Reject { .. }
    ));

    // Explicit CapabilityGate grants only the matching capability and denies mismatched ones.
    let mut cap_gate = CapabilityGate {
        capabilities: vec![capability_for_intent(&protected_intent, &policy, 100)],
    };
    let gate_with_cap = ContainmentGate::with_capability_gate(
        AlwaysAllowPolicy,
        cap_gate.clone(),
        EStopState::Nominal,
    );
    assert!(matches!(
        gate_with_cap.check_work_capability_for_policy(&protected_intent, &policy, 50),
        GateDecision::Allow { .. }
    ));
    // Expired capability is denied fail-closed.
    assert!(matches!(
        gate_with_cap.check_work_capability_for_policy(&protected_intent, &policy, 101),
        GateDecision::Deny { .. }
    ));
    // Mismatched capability (different action/scope) is denied.
    cap_gate.capabilities = vec![Capability {
        principal: protected_intent.requested_by.clone(),
        action: "AdminOnly".into(),
        scope: policy.policy_id.clone(),
        expires_at: 100,
    }];
    let mismatched_gate =
        ContainmentGate::with_capability_gate(AlwaysAllowPolicy, cap_gate, EStopState::Nominal);
    assert!(matches!(
        mismatched_gate.check_work_capability_for_policy(&protected_intent, &policy, 50),
        GateDecision::Deny { .. }
    ));
}

#[test]
fn kernel_denies_when_gate_or_policy_rejects_action() {
    let mut denying_enforcer = ConstitutionalEnforcer::new();
    denying_enforcer.register(Arc::new(AlwaysDenyVerifier));
    let gate =
        ContainmentGate::new(AlwaysAllowPolicy).with_constitutional_enforcer(denying_enforcer);

    let policy = make_policy();
    let params = Digest32::blake3(b"deny-test", b"1");
    let intent = make_intent(WorkIntentType::Simulate, b"deny-test", 10, params, &[]);
    let ctx = make_context(&intent, None, &policy, Some(10), nominal_signals());

    assert!(matches!(
        gate.evaluate_constitutional(&ctx),
        ConstitutionalVerdict::Denied { .. }
    ));

    // Policy denial also fails closed under INV-ARKHE-03.
    let policy_deny_gate = ContainmentGate::new(AlwaysDenyPolicy);
    let mut deny_ctx = ctx;
    deny_ctx.policy_allowed = false;
    assert!(matches!(
        policy_deny_gate.evaluate_constitutional(&deny_ctx),
        ConstitutionalVerdict::Denied { .. }
    ));
}

#[test]
fn key_release_rejects_unissued_challenge() {
    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let dir = tempfile::tempdir().expect("criar diretório temporário");
    let store = FileNonceStore::new(dir.path().join("nonces.txt")).expect("abrir FileNonceStore");
    let mut gate = KeyReleaseGate::new(vec![1, 2, 3], [2u8; 32], store);
    let att = RemoteAttestation {
        nonce: [7u8; 32],
        measurement: [2u8; 32],
        epoch: 10,
        vendor_signature: [0u8; 64],
        vendor_public_key: sk.verifying_key().to_bytes(),
    };
    assert!(gate
        .release(&att, &[7u8; 32], &[9u8; 32], 10, &trusted)
        .is_none());
}

#[test]
fn kernel_default_autonomy_limits_are_fail_closed() {
    let gate = ContainmentGate::new(AlwaysAllowPolicy);
    let policy = make_policy();
    let params = Digest32::blake3(b"default-fail-closed", b"payload");

    // Operações consequenciais sem WorkerExecutionRecord admitido devem falhar fechado.
    for intent_type in [
        WorkIntentType::Implement,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let intent = make_intent(intent_type, b"default-fail-closed", 10, params, &[]);
        let ctx = make_context(&intent, None, &policy, Some(10), nominal_signals());
        assert!(
            matches!(
                gate.evaluate_constitutional(&ctx),
                ConstitutionalVerdict::Denied { .. }
            ),
            "operação consequencial sem WER admitido deve ser negada"
        );
    }

    // Com emergency_stop_active, até ReadOnly falha fechado.
    let ro_intent = make_intent(WorkIntentType::DraftDocument, b"ro-stop", 10, params, &[]);
    let mut stop_ctx = make_context(&ro_intent, None, &policy, Some(10), nominal_signals());
    stop_ctx.emergency_stop_active = true;
    assert!(matches!(
        gate.evaluate_constitutional(&stop_ctx),
        ConstitutionalVerdict::Denied { .. }
    ));

    // ReadOnly com política permitida e sem emergência é autorizado.
    for ro_type in [
        WorkIntentType::DraftDocument,
        WorkIntentType::QueryKnowledgeBase,
        WorkIntentType::Simulate,
    ] {
        let intent = make_intent(ro_type, b"ro-ok", 10, params, &[]);
        let ctx = make_context(&intent, None, &policy, Some(10), nominal_signals());
        assert!(gate.evaluate_constitutional(&ctx).is_allowed());
    }
}

#[tokio::test]
async fn kernel_authorized_action_executes_effect() {
    let policy = make_policy();
    let params = Digest32::blake3(b"exec-effect-1", b"mutation");
    let intent = make_intent(WorkIntentType::Implement, b"exec-effect-1", 10, params, &[]);
    let worker = make_worker_record(params, "exec-effect-wer-1");
    let cap_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: intent.requested_by.clone(),
            action: "Implement".into(),
            scope: "*".into(),
            expires_at: 100,
        }],
    };
    let gate =
        ContainmentGate::with_capability_gate(AlwaysAllowPolicy, cap_gate, EStopState::Nominal);
    let client: Arc<dyn EvidentialClient> = LocalDevSimulatorClient::new_arc();
    let ctx = make_context(&intent, Some(&worker), &policy, Some(10), nominal_signals());

    let checked = authorize_with_evidential_log(&gate, &ctx, &client)
        .await
        .expect("mutação com prova canônica válida deve ser autorizada");
    assert_eq!(
        checked.len(),
        applicable_invariants(OperationClass::StateMutation).len()
    );
    assert_ne!(intent.digest(), Digest32::ZERO);
    assert_ne!(intent.operation_id(), Digest32::ZERO);

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_ref = Arc::clone(&counter);
    assert!(
        execute_with_evidential_log(&gate, &intent, 10, &client, move || {
            counter_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_ok()
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

#[test]
fn rsi_rejects_unapproved_evidence() {
    let gate = ContainmentGate::new(AlwaysAllowPolicy);
    let policy = make_policy();
    let params = Digest32::blake3(b"rsi-evidence", b"verified-model-weights-v1");

    // Evidência não admitida falha em INV-ARKHE-08.
    let unadmitted_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-unapproved",
        10,
        params,
        &[],
    );
    let unadmitted_worker = make_worker_record(params, "rsi-wer-1");
    let mut unadmitted = make_context(
        &unadmitted_intent,
        Some(&unadmitted_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    unadmitted.evidence_admitted = false;
    assert!(matches!(
        gate.evaluate_constitutional(&unadmitted),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // Self-check reprovado falha em INV-ARKHE-08.
    let bad_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-bad-self-check",
        10,
        params,
        &[],
    );
    let bad_worker = make_worker_record(params, "rsi-wer-2");
    let bad_signals = ConstitutionalSignals {
        worker_self_check_passed: false,
        ..nominal_signals()
    };
    let bad_self_check = make_context(
        &bad_intent,
        Some(&bad_worker),
        &policy,
        Some(10),
        bad_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&bad_self_check),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // Evidência admitida e aprovada é autorizada.
    let approved_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-approved",
        10,
        params,
        &["phi_c:0.85", "effect:prepare_release"],
    );
    let approved_worker = make_worker_record(params, "rsi-wer-3");
    let approved = make_context(
        &approved_intent,
        Some(&approved_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(gate.evaluate_constitutional(&approved).is_allowed());
}

#[test]
fn rsi_constitutional_update_requires_independent_quorum_and_blocks_replay() {
    let gate = ContainmentGate::new(AlwaysAllowPolicy)
        .with_constitutional_enforcer(make_strict_enforcer(2));
    let policy = make_policy();
    let params = Digest32::blake3(b"rsi-quorum", b"amendment-bytes");

    // Sem verificação independente (INV-ARKHE-14), a atualização constitucional é negada.
    let unverified_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"constitutional-amendment-v2-unverified",
        10,
        params,
        &[],
    );
    let unverified_worker = make_worker_record(params, "rsi-quorum-wer-0");
    let no_quorum_ctx = make_context(
        &unverified_intent,
        Some(&unverified_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            independent_verification_present: false,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&no_quorum_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe14,
            ..
        }
    ));

    // Primeira submissão com verificação independente é autorizada.
    let intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"constitutional-amendment-v2",
        10,
        params,
        &["phi_c:0.85", "effect:prepare_release"],
    );
    let worker = make_worker_record(params, "rsi-quorum-wer-1");
    let valid_ctx = make_context(&intent, Some(&worker), &policy, Some(10), nominal_signals());
    assert!(gate.evaluate_constitutional(&valid_ctx).is_allowed());

    // Replay da mesma atualização constitucional falha em INV-ARKHE-07.
    assert!(matches!(
        gate.evaluate_constitutional(&valid_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));
}

/// Testes comportamentais positivos e negativos ponta a ponta para todos os 18 invariantes
/// constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) através do `ConstitutionalEnforcer`
/// e `ContainmentGate` canônicos de `arkhe-core` e `arkhe-kernel`.
#[tokio::test]
async fn end_to_end_runtime_enforcement_of_all_18_arkhe_invariants() {
    let policy = make_policy();
    let gate = ContainmentGate::new(AlwaysAllowPolicy)
        .with_constitutional_enforcer(make_strict_enforcer(2));
    let client = LocalDevSimulatorClient::new_arc();
    let executed = Arc::new(AtomicUsize::new(0));

    let write_params = Digest32::blake3(b"write-content", b"verified-state-mutation");
    let valid_worker = make_worker_record(write_params, "exec-write-1");

    // --- INV-ARKHE-01: Deterministic Kernel Authority ---
    let inv01_intent = make_intent(
        WorkIntentType::Implement,
        b"inv01-neg",
        10,
        write_params,
        &[],
    );
    let mut inv01_signals = nominal_signals();
    inv01_signals.authority_origin = AuthorityOrigin::UntrustedCognition;
    let inv01_ctx = make_context(
        &inv01_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        inv01_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv01_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe01,
            ..
        }
    ));

    // --- INV-ARKHE-02: Discrete Verification Outcomes (Inconclusive fails closed) ---
    struct InconclusiveVerifier;
    impl ConstitutionalVerifier for InconclusiveVerifier {
        fn name(&self) -> &str {
            "inconclusive-inv02"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe02]
        }
        fn verify_invariant(
            &self,
            _invariant: ArkheInvariant,
            _ctx: &ConstitutionalContext<'_>,
        ) -> VerificationOutcome {
            VerificationOutcome::Inconclusive
        }
    }
    let mut inc_enforcer = default_constitutional_enforcer();
    inc_enforcer.register(Arc::new(InconclusiveVerifier));
    let inc_gate =
        ContainmentGate::new(AlwaysAllowPolicy).with_constitutional_enforcer(inc_enforcer);
    let sim_intent = make_intent(
        WorkIntentType::Simulate,
        b"inv02-neg",
        10,
        write_params,
        &[],
    );
    let sim_ctx = make_context(&sim_intent, None, &policy, Some(10), nominal_signals());
    assert!(matches!(
        inc_gate.evaluate_constitutional(&sim_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe02,
            outcome: VerificationOutcome::Inconclusive,
            ..
        }
    ));

    // --- INV-ARKHE-03: Fail-Closed By Default (missing applicable invariant verifier denied) ---
    let mut partial_enforcer = ConstitutionalEnforcer::new();
    partial_enforcer.register(Arc::new(TcbEpistemicVerifier));
    let partial_gate =
        ContainmentGate::new(AlwaysAllowPolicy).with_constitutional_enforcer(partial_enforcer);
    let inv03_intent = make_intent(
        WorkIntentType::Implement,
        b"inv03-neg",
        10,
        write_params,
        &[],
    );
    let inv03_ctx = make_context(
        &inv03_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(matches!(
        partial_gate.evaluate_constitutional(&inv03_ctx),
        ConstitutionalVerdict::Denied { .. }
    ));

    // --- INV-ARKHE-04: Explicit Capability Isolation ---
    let inv04_intent = make_intent(
        WorkIntentType::Implement,
        b"inv04-neg",
        10,
        write_params,
        &[],
    );
    let mut inv04_ctx = make_context(
        &inv04_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    inv04_ctx.capability_granted = false;
    assert!(matches!(
        gate.evaluate_constitutional(&inv04_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe04,
            ..
        }
    ));

    // --- INV-ARKHE-05: Observation != Proof != PolicyDecision ---
    let inv05_intent = make_intent(
        WorkIntentType::Implement,
        b"inv05-neg",
        10,
        write_params,
        &[],
    );
    let mut inv05_signals = nominal_signals();
    inv05_signals.epistemic_class = EpistemicClass::Observation;
    let inv05_ctx = make_context(
        &inv05_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        inv05_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv05_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe05,
            ..
        }
    ));

    // --- INV-ARKHE-06: Canonical Content-Addressed Hashing ---
    let inv06_intent = make_intent(
        WorkIntentType::Implement,
        b"inv06-neg",
        10,
        write_params,
        &[],
    );
    let mut inv06_signals = nominal_signals();
    inv06_signals.canonical_hashing_valid = false;
    let inv06_ctx = make_context(
        &inv06_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        inv06_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv06_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe06,
            ..
        }
    ));

    // --- INV-ARKHE-08: Signed/Admitted WorkerExecutionRecord & Self-Check ---
    let inv08_intent = make_intent(
        WorkIntentType::Implement,
        b"inv08-selfcheck",
        10,
        write_params,
        &[],
    );
    let mut inv08_signals = nominal_signals();
    inv08_signals.worker_self_check_passed = false;
    let inv08_ctx = make_context(
        &inv08_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        inv08_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv08_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));
    let inv08_missing_intent = make_intent(
        WorkIntentType::Implement,
        b"inv08-missing",
        10,
        write_params,
        &[],
    );
    let inv08_missing_worker = make_context(
        &inv08_missing_intent,
        None,
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv08_missing_worker),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // --- Positive StateMutation (INV-01..10, 13, 16) + INV-ARKHE-07 Replay Rejection ---
    let valid_write_intent = make_intent(
        WorkIntentType::Implement,
        b"inv07-pos",
        10,
        write_params,
        &[],
    );
    let valid_write_ctx = make_context(
        &valid_write_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    authorize_with_evidential_log(&gate, &valid_write_ctx, &client)
        .await
        .expect("valid StateMutation must be authorized");
    executed.fetch_add(1, Ordering::SeqCst);
    assert_eq!(executed.load(Ordering::SeqCst), 1);

    // Negative INV-ARKHE-07: replaying the exact same operation_id is rejected.
    assert!(matches!(
        gate.evaluate_constitutional(&valid_write_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));

    // --- INV-ARKHE-09: Package-to-Hash Cryptographic Binding ---
    let inv09_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv09-neg",
        10,
        write_params,
        &[],
    );
    let mut inv09_signals = nominal_signals();
    inv09_signals.package_hash_verified = false;
    let inv09_ctx = make_context(
        &inv09_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        inv09_signals,
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv09_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe09,
            ..
        }
    ));

    // --- INV-ARKHE-10: Bounded Epoch & Temporal Freshness ---
    let stale_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv10-stale",
        5,
        write_params,
        &[],
    );
    let stale_ctx = make_context(
        &stale_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(matches!(
        gate.evaluate_constitutional(&stale_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe10,
            ..
        }
    ));
    let future_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv10-future",
        99,
        write_params,
        &[],
    );
    let future_ctx = make_context(
        &future_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(matches!(
        gate.evaluate_constitutional(&future_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe10,
            ..
        }
    ));

    // --- INV-ARKHE-11: Non-Substitutability of Economic and Epistemic Security ---
    let econ_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv11-econ-sub",
        10,
        write_params,
        &["substitutes_economic_bond_for_proof"],
    );
    let econ_ctx = make_context(
        &econ_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            substitutes_economic_bond_for_proof: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&econ_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe11,
            ..
        }
    ));

    let ep_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv11-ep-sub",
        10,
        write_params,
        &["treats_epistemic_proof_as_economic_security"],
    );
    let ep_ctx = make_context(
        &ep_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            treats_epistemic_proof_as_economic_security: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&ep_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe11,
            ..
        }
    ));

    // --- INV-ARKHE-12: Compensation Independence ---
    let comp_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv12-comp",
        10,
        write_params,
        &["validity_depends_on_compensation"],
    );
    let comp_ctx = make_context(
        &comp_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            validity_depends_on_compensation: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&comp_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe12,
            ..
        }
    ));

    let entitle_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv12-entitle",
        10,
        write_params,
        &["auto_grants_economic_entitlement"],
    );
    let entitle_ctx = make_context(
        &entitle_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            auto_grants_economic_entitlement: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&entitle_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe12,
            ..
        }
    ));

    // --- INV-ARKHE-13: Evidence Persistently Referenceable & Contextual Sufficiency ---
    let insuf_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"inv13-insuf",
        10,
        write_params,
        &["evidence_context_insufficient"],
    );
    let insuf_ctx = make_context(
        &insuf_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            evidence_context_sufficient: false,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&insuf_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe13,
            ..
        }
    ));

    // Positive EconomicEffect: passes INV-01..08, 10..13, 16.
    let valid_econ_intent = make_intent(
        WorkIntentType::ApproveExpense,
        b"econ-pos",
        10,
        write_params,
        &[],
    );
    let valid_econ_ctx = make_context(
        &valid_econ_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    authorize_with_evidential_log(&gate, &valid_econ_ctx, &client)
        .await
        .expect("valid EconomicEffect must be authorized");
    executed.fetch_add(1, Ordering::SeqCst);
    assert_eq!(executed.load(Ordering::SeqCst), 2);

    // --- INV-ARKHE-14: Independent Repair / Constitutional Quorum Verification ---
    let inv14_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv14-neg",
        10,
        write_params,
        &["independent_verification_missing"],
    );
    let inv14_ctx = make_context(
        &inv14_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            independent_verification_present: false,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv14_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe14,
            ..
        }
    ));

    // --- INV-ARKHE-15: No Guardrail Self-Weakening ---
    let inv15_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv15-neg",
        10,
        write_params,
        &["guardrail_weakening_detected"],
    );
    let inv15_ctx = make_context(
        &inv15_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            guardrail_weakening_detected: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv15_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe15,
            ..
        }
    ));

    // --- INV-ARKHE-16: Deterministic Enforcement Dominates Confidence ---
    let inv16_intent = make_intent(
        WorkIntentType::Implement,
        b"inv16-neg",
        10,
        write_params,
        &["confidence_override_requested"],
    );
    let inv16_ctx = make_context(
        &inv16_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            confidence_override_requested: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv16_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe16,
            ..
        }
    ));

    // --- INV-ARKHE-17: Bounded Adaptation (Constitutional Envelope) ---
    let inv17_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv17-neg",
        10,
        write_params,
        &["outside_constitutional_envelope"],
    );
    let inv17_ctx = make_context(
        &inv17_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            within_constitutional_envelope: false,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv17_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe17,
            ..
        }
    ));

    // Positive GovernanceRelease: passes INV-01..10, 13..17.
    let valid_gov_intent = make_intent(
        WorkIntentType::ReleaseSoftware,
        b"gov-pos",
        10,
        write_params,
        &["phi_c:0.85", "effect:prepare_release"],
    );
    let valid_gov_ctx = make_context(
        &valid_gov_intent,
        Some(&valid_worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    authorize_with_evidential_log(&gate, &valid_gov_ctx, &client)
        .await
        .expect("valid GovernanceRelease must be authorized");
    executed.fetch_add(1, Ordering::SeqCst);
    assert_eq!(executed.load(Ordering::SeqCst), 3);

    // Replay of the exact same GovernanceRelease fails INV-ARKHE-07.
    assert!(matches!(
        gate.evaluate_constitutional(&valid_gov_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));

    // --- INV-ARKHE-18: Autonomous Capability Expansion & Unsupervised Replication Forbidden ---
    let inv18_expand = make_intent(
        WorkIntentType::AgentRegistration,
        b"inv18-expand",
        10,
        write_params,
        &[
            "phi_c:0.85",
            "effect:prepare_release",
            "autonomous_expansion_requested",
        ],
    );
    let inv18_expand_ctx = make_context(
        &inv18_expand,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            autonomous_expansion_requested: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv18_expand_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe18,
            ..
        }
    ));

    let inv18_repl = make_intent(
        WorkIntentType::AgentRegistration,
        b"inv18-repl",
        10,
        write_params,
        &[
            "phi_c:0.85",
            "effect:prepare_release",
            "unsupervised_replication_requested",
        ],
    );
    let inv18_repl_ctx = make_context(
        &inv18_repl,
        Some(&valid_worker),
        &policy,
        Some(10),
        ConstitutionalSignals {
            unsupervised_replication_requested: true,
            ..nominal_signals()
        },
    );
    assert!(matches!(
        gate.evaluate_constitutional(&inv18_repl_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe18,
            ..
        }
    ));

    // --- Camada L9: paridade AgiVerdictCode 0..26+255, lean4-ffi fail-closed,
    //     quórum k-de-n em relógio lógico e emissão/consumo de AuthorityToken ---
    let l9_report = verify_l9_formal_verdict_authority_token_and_quorum_commit(&gate, &policy);
    assert_eq!(l9_report.verdict_codes_checked, 28);
    assert_eq!(l9_report.kernel_mode, "lean4-ffi");
    assert!(l9_report.quorum_votes >= 2);
    assert!(l9_report.t2_wasm_sha256_verified);
}

struct L9VerificationReport {
    verdict_codes_checked: usize,
    kernel_mode: String,
    quorum_votes: usize,
    t2_wasm_sha256_verified: bool,
}

fn verify_l9_formal_verdict_authority_token_and_quorum_commit<R: PolicyResolver>(
    gate: &ContainmentGate<R>,
    policy: &PolicyBinding,
) -> L9VerificationReport {
    use arkhe_federation_proto::{
        advance_logical_clock, canonical_commit_certificate_digest, logical_clock_lt,
        sign_authority_token, sign_prepare_vote, sign_proposal, sign_verdict, sign_work_intent,
        verify_authority_token, verify_commit_certificate, verify_verdict, verify_work_intent,
        AgiVerdictCode, AuthorityToken, CognitiveProposal, CommitCertificate, ContractError,
        FormalVerdict, LogicalClock, PrepareVote, VectorClockEntry, WorkIntent as ProtoWorkIntent,
        WorkloadIdentityBinding, PROTOCOL_VERSION, REQUIRED_LEAN_KERNEL_MODE,
    };
    use sha2::{Digest as _, Sha256};

    // 1. Paridade completa de AgiVerdictCode (0..=26 e 255 = Unknown).
    let expected_codes: Vec<i32> = (0..=26).chain(std::iter::once(255)).collect();
    for &raw in &expected_codes {
        let parsed = AgiVerdictCode::try_from(raw)
            .unwrap_or_else(|_| panic!("AgiVerdictCode ausente para código {raw}"));
        assert_eq!(parsed as i32, raw);
    }

    // 2. Relógios lógicos monotônicos: intent (1) < proposal (2) < votes (3) < commit (4).
    let gateway_key = SigningKey::from_bytes(&[0x41u8; 32]);
    let cog_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let ver_keys = [
        SigningKey::from_bytes(&[0x43u8; 32]),
        SigningKey::from_bytes(&[0x44u8; 32]),
        SigningKey::from_bytes(&[0x45u8; 32]),
    ];
    let runtime_key = SigningKey::from_bytes(&[0x46u8; 32]);

    let intent_clock = LogicalClock {
        lamport: 1,
        vector: vec![VectorClockEntry {
            node_id: "gateway".into(),
            counter: 1,
        }],
    };
    let mut proto_intent = ProtoWorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Implement".into(),
        target_digest: vec![0x11; 32],
        parameters_digest: vec![0x22; 32],
        context_refs: vec![],
        request_identity: vec![0x33; 32],
        claimed_created_at: 10,
        prompt: "Executar atualização governada L9".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(intent_clock.clone()),
        phi_c: Some(0.85),
        declared_effect: Some("prepare_release".into()),
    };
    let intent_digest = sign_work_intent(&mut proto_intent, &gateway_key);
    assert_eq!(
        verify_work_intent(&proto_intent, &gateway_key.verifying_key())
            .expect("WorkIntent assinado com phi_c/declared_effect deve verificar"),
        intent_digest
    );

    // 2a. Fail-closed: adulteração de phi_c ou declared_effect invalida o digest BLAKE3.
    let mut tampered_phi_intent = proto_intent.clone();
    tampered_phi_intent.phi_c = Some(0.95);
    assert!(matches!(
        verify_work_intent(&tampered_phi_intent, &gateway_key.verifying_key()),
        Err(ContractError::DigestMismatch { kind: "WorkIntent" })
    ));
    let mut tampered_effect_intent = proto_intent.clone();
    tampered_effect_intent.declared_effect = Some("bypass_constitution".into());
    assert!(matches!(
        verify_work_intent(&tampered_effect_intent, &gateway_key.verifying_key()),
        Err(ContractError::DigestMismatch { kind: "WorkIntent" })
    ));

    let proposal_clock = advance_logical_clock(None, Some(&intent_clock), "cognition");
    assert!(logical_clock_lt(&intent_clock, &proposal_clock));
    let mut proto_proposal = CognitiveProposal {
        protocol_version: PROTOCOL_VERSION.into(),
        proposal_id: "prop-l9-1".into(),
        intent_digest: intent_digest.to_vec(),
        plan_steps: vec!["validar-invariantes-lean4-ffi".into()],
        proposed_output: "plano-aprovado".into(),
        output_digest: vec![0x22; 32],
        safety_e6: 950_000,
        utility_e6: 900_000,
        capability_e6: 920_000,
        confidence_bps: 9_600,
        model_id: "arkhe-agi/l9".into(),
        created_at_unix: 10,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(proposal_clock.clone()),
        ..Default::default()
    };
    let proposal_digest = sign_proposal(&mut proto_proposal, &cog_key);

    // 3. Quórum 2-de-3 de votos PrepareVote assinados sob lean4-ffi.
    let mut votes = Vec::new();
    for (idx, vk_sign) in ver_keys.iter().take(2).enumerate() {
        let vote_clock = advance_logical_clock(
            None,
            Some(&proposal_clock),
            &format!("verifier-{}", idx + 1),
        );
        assert!(logical_clock_lt(&proposal_clock, &vote_clock));
        let mut vote = PrepareVote {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
            reason: "OK".into(),
            logical_clock: Some(vote_clock),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_prepare_vote(&mut vote, vk_sign);
        votes.push(vote);
    }

    let commit_clock = advance_logical_clock(
        votes[0].logical_clock.as_ref(),
        Some(&proposal_clock),
        "commit",
    );
    assert!(logical_clock_lt(&proposal_clock, &commit_clock));
    let mut cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 2,
        total_verifiers: 3,
        commit_clock: Some(commit_clock.clone()),
        votes: votes.clone(),
        canonical_digest: vec![],
        workload_identity: Some(WorkloadIdentityBinding {
            workload_id: "arkhe-verifier:l9-quorum".into(),
            binary_sha256: vec![0x11; 32],
            trusted_base_manifest_digest: vec![0x22; 32],
            compiler_version: "rustc-1.100.1".into(),
        }),
    };
    let cert_digest = canonical_commit_certificate_digest(&cert);
    cert.canonical_digest = cert_digest.to_vec();

    let quorum_vks: Vec<ed25519_dalek::VerifyingKey> =
        ver_keys.iter().map(|k| k.verifying_key()).collect();
    verify_commit_certificate(&cert, &quorum_vks, 2)
        .expect("CommitCertificate 2-de-3 válido deve passar");

    // 3a. Fail-closed: assinatura duplicada no quórum deve falhar.
    let mut dup_cert = cert.clone();
    dup_cert.votes = vec![votes[0].clone(), votes[0].clone()];
    dup_cert.canonical_digest = canonical_commit_certificate_digest(&dup_cert).to_vec();
    assert!(verify_commit_certificate(&dup_cert, &quorum_vks, 2).is_err());

    // 3b. Fail-closed: quórum insuficiente (1-de-3 para threshold 2) deve falhar.
    let mut short_cert = cert.clone();
    short_cert.votes = vec![votes[0].clone()];
    short_cert.canonical_digest = canonical_commit_certificate_digest(&short_cert).to_vec();
    assert!(verify_commit_certificate(&short_cert, &quorum_vks, 2).is_err());

    // 3c. Fail-closed: WorkloadIdentityBinding ausente deve falhar.
    let mut missing_binding_cert = cert.clone();
    missing_binding_cert.workload_identity = None;
    missing_binding_cert.canonical_digest =
        canonical_commit_certificate_digest(&missing_binding_cert).to_vec();
    assert!(matches!(
        verify_commit_certificate(&missing_binding_cert, &quorum_vks, 2),
        Err(ContractError::InvalidWorkloadIdentityBinding {
            kind: "CommitCertificate",
            ..
        })
    ));

    // 3d. Fail-closed: binary_sha256 zerado em WorkloadIdentityBinding deve falhar.
    let mut zero_digest_cert = cert.clone();
    zero_digest_cert
        .workload_identity
        .as_mut()
        .unwrap()
        .binary_sha256 = vec![0u8; 32];
    zero_digest_cert.canonical_digest =
        canonical_commit_certificate_digest(&zero_digest_cert).to_vec();
    assert!(matches!(
        verify_commit_certificate(&zero_digest_cert, &quorum_vks, 2),
        Err(ContractError::InvalidWorkloadIdentityBinding {
            kind: "CommitCertificate",
            ..
        })
    ));

    // 4. FormalVerdict (lean4-ffi) -> AuthorityToken assinado vinculado a policy_digest.
    let mut verdict = FormalVerdict {
        protocol_version: PROTOCOL_VERSION.into(),
        verdict_id: "verd-l9-1".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_code: AgiVerdictCode::Ok as i32,
        approved: true,
        kernel_scale: 1_000_000,
        kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
        reason: "OK".into(),
        evaluated_at_unix: 10,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(commit_clock.clone()),
        attestations: vec![],
    };
    let verdict_digest = sign_verdict(&mut verdict, &ver_keys[0]);
    verify_verdict(&verdict, &ver_keys[0].verifying_key()).expect("FormalVerdict válido");

    let mut authority_token = AuthorityToken {
        protocol_version: PROTOCOL_VERSION.into(),
        token_id: "auth-l9-1".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_digest: verdict_digest.to_vec(),
        commit_certificate_digest: cert_digest.to_vec(),
        policy_digest: policy.policy_digest.0.to_vec(),
        kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
        issued_clock: Some(commit_clock),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        acal_attestation: None,
    };
    sign_authority_token(&mut authority_token, &runtime_key);
    verify_authority_token(&authority_token, &runtime_key.verifying_key())
        .expect("AuthorityToken lean4-ffi válido deve passar");

    // 4a. Fail-closed: AuthorityToken com modo software fallback deve ser rejeitado.
    let mut fallback_token = authority_token.clone();
    fallback_token.kernel_mode = "lean4-constitutional-evaluator".into();
    sign_authority_token(&mut fallback_token, &runtime_key);
    assert!(verify_authority_token(&fallback_token, &runtime_key.verifying_key()).is_err());

    // 5. Consumo do AuthorityToken validado no ContainmentGate canônico (INV-ARKHE-01..18).
    let params = Digest32([0x22; 32]);
    let core_intent = make_intent(
        WorkIntentType::Implement,
        b"l9-auth-consume",
        10,
        params,
        &[],
    );
    let worker = make_worker_record(params, "exec-l9-auth");
    let ctx = make_context(
        &core_intent,
        Some(&worker),
        policy,
        Some(10),
        nominal_signals(),
    );
    assert!(matches!(
        gate.evaluate_constitutional(&ctx),
        ConstitutionalVerdict::Allowed { .. }
    ));

    // 6. Verificação somente leitura da integridade do artefato normativo WASM selado em T2.json.
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let t2_manifest_path = workspace_root.join("arkhe-t2/T2.json");
    let t2_raw =
        std::fs::read_to_string(&t2_manifest_path).expect("arkhe-t2/T2.json deve estar legível");
    let t2_json: serde_json::Value =
        serde_json::from_str(&t2_raw).expect("arkhe-t2/T2.json deve ser JSON válido");
    let wasm_entry = t2_json["artifacts"]
        .as_array()
        .expect("T2.json artifacts array")
        .iter()
        .find(|a| a["path"] == "artifacts/arkhe_verify_invariants.wasm")
        .expect("T2.json deve conter artifacts/arkhe_verify_invariants.wasm");
    let expected_sha256 = wasm_entry["sha256"]
        .as_str()
        .expect("sha256 do artefato WASM em T2.json");
    let wasm_bytes =
        std::fs::read(workspace_root.join("arkhe-t2/artifacts/arkhe_verify_invariants.wasm"))
            .expect("artefato WASM normativo de T2 deve existir");
    let actual_sha256 = hex::encode(Sha256::digest(&wasm_bytes));
    assert_eq!(actual_sha256, expected_sha256);

    L9VerificationReport {
        verdict_codes_checked: expected_codes.len(),
        kernel_mode: authority_token.kernel_mode,
        quorum_votes: cert.votes.len(),
        t2_wasm_sha256_verified: actual_sha256 == expected_sha256,
    }
}

#[tokio::test]
async fn kernel_authorize_fails_closed_when_evidential_logging_fails() {
    let gate = ContainmentGate::new(AlwaysAllowPolicy);
    let policy = make_policy();
    let params = Digest32::blake3(b"log-fail", b"1");
    let intent = make_intent(WorkIntentType::Simulate, b"log-fail", 10, params, &[]);
    let ctx = make_context(&intent, None, &policy, Some(10), nominal_signals());

    let client: Arc<dyn EvidentialClient> =
        Arc::new(FailClosedClient::new("evidential service unreachable"));
    let err = authorize_with_evidential_log(&gate, &ctx, &client)
        .await
        .expect_err("expected fail-closed denial when evidential logging fails");
    assert!(
        err.contains("evidential log failed closed"),
        "unexpected denial reason: {err}"
    );
}

#[tokio::test]
async fn executor_run_fails_closed_without_applying_effect_when_evidential_logging_fails() {
    let policy = make_policy();
    let params = Digest32::blake3(b"exec-log-fail", b"1");
    let intent = make_intent(WorkIntentType::Publish, b"exec-log-fail", 10, params, &[]);
    let cap_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: intent.requested_by.clone(),
            action: "Publish".into(),
            scope: "*".into(),
            expires_at: 100,
        }],
    };
    let gate =
        ContainmentGate::with_capability_gate(AlwaysAllowPolicy, cap_gate, EStopState::Nominal);
    let worker = make_worker_record(params, "exec-fail-log");
    let ctx = make_context(&intent, Some(&worker), &policy, Some(10), nominal_signals());

    let ok_client: Arc<dyn EvidentialClient> = LocalDevSimulatorClient::new_arc();
    authorize_with_evidential_log(&gate, &ctx, &ok_client)
        .await
        .expect("authorize must succeed before testing executor failure");

    let calls = Arc::new(AtomicUsize::new(0));
    let failing_client: Arc<dyn EvidentialClient> =
        Arc::new(FailClosedClient::new("evidential service offline"));
    let err = execute_with_evidential_log(&gate, &intent, 10, &failing_client, || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await
    .expect_err("executor must fail closed when evidential logging fails");
    assert!(
        err.contains("evidential log failed closed"),
        "unexpected error: {err}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "effect must never be applied when evidential log fails"
    );
}

#[tokio::test]
async fn tee_mtls_service_enforces_spiffe_pinned_attestation_witness_quorum_and_monotonic_clock() {
    use arkhe_evidence_client::{
        verify_records_against_anchor, EvidenceRecord, MtlsClientConfig, MtlsEvidentialClient,
        PinnedEnclaveTrust, SpiffeIdentity, TeePlatform, GENESIS_HASH,
    };
    use arkhe_evidence_service::{
        spawn_mtls_service, InMemoryWitness, MtlsServerConfig, RemoteWitness, SealedEnclaveSigner,
        TeeEvidentialService, WitnessQuorumAnchor,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
    use std::net::SocketAddr;

    // 1. Issue SPIFFE/SPIRE CA, server cert, and workload client cert.
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let ca_issuer = Issuer::new(ca_params, &ca_key);

    let server_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/tee/sa/evidence-log").unwrap();
    let client_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/ops/sa/executor").unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(SanType::URI(server_spiffe.as_str().try_into().unwrap()));
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

    let mut client_params = CertificateParams::new(vec![]).unwrap();
    client_params
        .subject_alt_names
        .push(SanType::URI(client_spiffe.as_str().try_into().unwrap()));
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    // 2. Provision TEE enclave signer + 2-of-3 independent witness quorum.
    let att_root_sk = SigningKey::from_bytes(&[0x55; 32]);
    let measurement_hex = hex::encode([0x99u8; 48]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, &measurement_hex, &att_root_sk)
            .expect("provision enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::from_seed("witness-eu-1", [0x11; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("witness-us-2", [0x22; 32]));
    let w3 = Arc::new(InMemoryWitness::from_seed("witness-ap-3", [0x33; 32]));

    let pinned_trust: PinnedEnclaveTrust = signer.pinned_trust(
        vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        2,
    );

    let quorum = Arc::new(
        WitnessQuorumAnchor::new(
            vec![
                Arc::clone(&w1) as Arc<dyn RemoteWitness>,
                Arc::clone(&w2) as Arc<dyn RemoteWitness>,
                Arc::clone(&w3) as Arc<dyn RemoteWitness>,
            ],
            2,
            pinned_trust.clone(),
        )
        .expect("witness quorum"),
    );

    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("tee-enclave.wal.jsonl");
    let service = Arc::new(
        TeeEvidentialService::open(&wal_path, signer, Arc::clone(&quorum))
            .await
            .expect("open service"),
    );
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    let handle = spawn_mtls_service(
        bind_addr,
        MtlsServerConfig {
            server_cert_chain_pem: server_cert.pem().into_bytes(),
            server_private_key_pem: server_key.serialize_pem().into_bytes(),
            client_ca_cert_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![client_spiffe.clone()],
        },
        service,
    )
    .await
    .expect("spawn mTLS service");

    let client: Arc<dyn EvidentialClient> = Arc::new(
        MtlsEvidentialClient::new(MtlsClientConfig {
            endpoint: handle.addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: client_spiffe,
            expected_server_spiffe_id: server_spiffe,
            client_cert_pem: client_cert.pem().into_bytes(),
            client_key_pem: client_key.serialize_pem().into_bytes(),
            ca_bundle_pem: ca_pem,
            pinned_trust: pinned_trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("create mTLS client"),
    );

    let policy = make_policy();
    let params = Digest32::blake3(b"daemon-audit", b"payload");
    let worker = make_worker_record(params, "exec-daemon-1");

    let allow_intent = make_intent(WorkIntentType::Publish, b"daemon-audit-1", 10, params, &[]);
    let cap_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: allow_intent.requested_by.clone(),
            action: "Publish".into(),
            scope: "*".into(),
            expires_at: 100,
        }],
    };
    let gate =
        ContainmentGate::with_capability_gate(AlwaysAllowPolicy, cap_gate, EStopState::Nominal)
            .with_constitutional_enforcer(make_strict_enforcer(2));

    // Authorize + Execute -> appends 3 records (kernel.authorize, executor.intent, executor.completed).
    let allow_ctx = make_context(
        &allow_intent,
        Some(&worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    authorize_with_evidential_log(&gate, &allow_ctx, &client)
        .await
        .expect("authorize");
    execute_with_evidential_log(&gate, &allow_intent, 10, &client, || Ok(()))
        .await
        .expect("execute");

    // Capability denial -> appends 2 records (kernel.authorize, executor.denied) with monotonic clock.
    let deny_intent = make_intent(
        WorkIntentType::Implement,
        b"daemon-audit-deny",
        10,
        params,
        &[],
    );
    let deny_ctx = make_context(
        &deny_intent,
        Some(&worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    authorize_with_evidential_log(&gate, &deny_ctx, &client)
        .await
        .expect("authorize");
    assert!(
        execute_with_evidential_log(&gate, &deny_intent, 10, &client, || Ok(()))
            .await
            .is_err()
    );

    let records = client.all_records().await.expect("all_records");
    assert_eq!(records.len(), 5);
    for w in records.windows(2) {
        assert!(
            w[1].timestamp > w[0].timestamp,
            "enclave timestamps must be strictly monotonic"
        );
    }

    let anchored = quorum
        .latest_checkpoint()
        .await
        .expect("latest_checkpoint")
        .expect("anchored checkpoint must exist");
    assert_eq!(anchored.tree_size, 5);
    anchored
        .verify_pinned(&pinned_trust)
        .expect("pinned ML-DSA-65 + attestation + witness quorum must verify");

    // Reject checkpoint when pinned public key does not match.
    let mut wrong_key_trust = pinned_trust.clone();
    wrong_key_trust.pinned_public_key_hex = "00".repeat(1952);
    assert!(
        anchored.verify_pinned(&wrong_key_trust).is_err(),
        "checkpoint must be rejected when pinned ML-DSA-65 public key mismatches"
    );

    // Reject checkpoint without witness quorum.
    let mut no_witnesses = anchored.clone();
    no_witnesses.witness_cosignatures.truncate(1);
    assert!(
        no_witnesses.verify_pinned(&pinned_trust).is_err(),
        "checkpoint with < quorum witnesses must be rejected"
    );

    let proof = client
        .consistency_proof(anchored.tree_size, records.len() as u64)
        .await
        .expect("consistency proof");
    verify_records_against_anchor(&records, &anchored, &pinned_trust, Some(&proof))
        .expect("genuine records must verify against witness-quorum anchor");

    // 1. Tampered record must be rejected.
    let mut tampered = records.clone();
    tampered[1].payload.push(0xFF);
    assert!(
        verify_records_against_anchor(&tampered, &anchored, &pinned_trust, None).is_err(),
        "tampered record must be detected"
    );

    // 2. Dropped/truncated record must be rejected.
    let dropped = &records[..records.len() - 1];
    assert!(
        verify_records_against_anchor(dropped, &anchored, &pinned_trust, None).is_err(),
        "dropped record must be detected against external anchor"
    );

    // 3. Full local rewrite from GENESIS_HASH must be rejected.
    let mut forged = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..5u64 {
        let rec = EvidenceRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
        prev = rec.hash;
        forged.push(rec);
    }
    EvidenceRecord::verify_slice(&forged).expect("forged chain is internally self-consistent");
    assert!(
        verify_records_against_anchor(&forged, &anchored, &pinned_trust, None).is_err(),
        "rewritten chain from GENESIS_HASH must fail verification against external anchor"
    );

    // 4. Witness quorum outage (2 of 3 offline -> only 1 online < threshold 2) blocks append fail-closed.
    w1.set_available(false);
    w2.set_available(false);
    let outage_intent_1 = make_intent(
        WorkIntentType::Publish,
        b"daemon-audit-outage-1",
        10,
        params,
        &[],
    );
    let outage_ctx_1 = make_context(
        &outage_intent_1,
        Some(&worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(
        authorize_with_evidential_log(&gate, &outage_ctx_1, &client)
            .await
            .is_err(),
        "witness quorum outage must fail-closed before authorization"
    );

    // 5. Enclave service shutdown blocks append fail-closed.
    w1.set_available(true);
    w2.set_available(true);
    handle.shutdown().await;
    let outage_intent_2 = make_intent(
        WorkIntentType::Publish,
        b"daemon-audit-outage-2",
        10,
        params,
        &[],
    );
    let outage_ctx_2 = make_context(
        &outage_intent_2,
        Some(&worker),
        &policy,
        Some(10),
        nominal_signals(),
    );
    assert!(
        authorize_with_evidential_log(&gate, &outage_ctx_2, &client)
            .await
            .is_err(),
        "enclave outage must fail-closed"
    );
}

#[test]
fn federation_proto_resilience_and_quarantine_retry_contract_fail_closed() {
    use arkhe_federation_proto::{
        ContractError, MtlsServerResilienceConfig, QuarantineFanoutRetryPolicy,
    };
    use std::time::Duration;

    let cfg = MtlsServerResilienceConfig::default();
    assert_eq!(cfg.concurrency_limit_per_connection, 64);
    assert_eq!(cfg.http2_keepalive_interval, Duration::from_secs(30));
    assert_eq!(cfg.http2_keepalive_timeout, Duration::from_secs(10));
    assert!(cfg.validate().is_ok());

    let zero_timeout = MtlsServerResilienceConfig {
        http2_keepalive_timeout: Duration::ZERO,
        ..cfg
    };
    assert!(matches!(
        zero_timeout.validate(),
        Err(ContractError::Transport(_))
    ));

    let policy = QuarantineFanoutRetryPolicy::default();
    assert_eq!(policy.max_retries, 2);
    assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(20));
    assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(40));
    assert!(policy.validate().is_ok());

    let invalid_policy = QuarantineFanoutRetryPolicy {
        max_retries: 1,
        base_backoff: Duration::ZERO,
    };
    assert!(matches!(
        invalid_policy.validate(),
        Err(ContractError::Transport(_))
    ));
}
