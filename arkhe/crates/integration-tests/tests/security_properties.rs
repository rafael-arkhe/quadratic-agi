//! Testes de integração comportamentais das propriedades de segurança e dos 18 invariantes
//! constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) executados diretamente contra os crates
//! canônicos `arkhe-kernel` e `arkhe-core`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::enforcement::{
    applicable_invariants, AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer,
    ConstitutionalSignals, ConstitutionalVerdict, ConstitutionalVerifier, EpistemicClass,
    OperationClass,
};
use arkhe_core::invariants::{ArkheInvariant, VerificationOutcome};
use arkhe_core::work::{RequestIdentity, WorkIntent, WorkIntentType};
use arkhe_core::worker::WorkerExecutionRecord;
use arkhe_core::Digest32;
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::FileNonceStore;
use arkhe_evidence_client::{EvidentialLogClient, FailClosedErrorClient, LocalDevSimulatorClient};
use arkhe_kernel::constitutional::{
    default_constitutional_enforcer, AntiExpansionVerifier, ConfinementVerifier,
    EpistemicEconomicVerifier, GovernanceGateVerifier, TcbEpistemicVerifier,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

fn strict_constitutional_enforcer(max_epoch_window: i64) -> ConstitutionalEnforcer {
    let mut enforcer = ConstitutionalEnforcer::new();
    enforcer.register(Arc::new(TcbEpistemicVerifier));
    enforcer.register(Arc::new(
        ConfinementVerifier::with_strict_journal_and_window(max_epoch_window),
    ));
    enforcer.register(Arc::new(EpistemicEconomicVerifier));
    enforcer.register(Arc::new(GovernanceGateVerifier));
    enforcer.register(Arc::new(AntiExpansionVerifier));
    enforcer
}

fn make_work_intent(
    intent_type: WorkIntentType,
    request_seed: &[u8],
    claimed_created_at: i64,
    params_seed: &[u8],
) -> WorkIntent {
    WorkIntent {
        requested_by: "did:arkhe:operator-1".into(),
        intent_type,
        target: Digest32::blake3(b"AKG:TEST:TARGET:v1\0", request_seed),
        parameters_digest: Digest32::blake3(b"AKG:TEST:PARAMS:v1\0", params_seed),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(request_seed),
        claimed_created_at,
    }
}

fn make_worker_record(intent: &WorkIntent, execution_id: &str) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-worker-deterministic".into(),
        module_version: "1.0.0".into(),
        input_digest: intent.digest(),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![Digest32::blake3(
            b"AKG:ATTEST:v1\0",
            execution_id.as_bytes(),
        )],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: execution_id.into(),
    }
}

/// Constrói sinais constitucionais explicitamente verificados pelo kernel para
/// testes que isolam a violação de um único invariante ou o caminho feliz.
fn verified_signals() -> ConstitutionalSignals {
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
    now_epoch: Option<i64>,
    signals: ConstitutionalSignals,
) -> ConstitutionalContext<'a> {
    ConstitutionalContext {
        operation_class: OperationClass::from_intent_type(&intent.intent_type),
        intent,
        worker_record,
        policy_id: "policy-constitutional-v1",
        policy_digest: Digest32::blake3(b"AKG:POLICY:v1\0", b"policy-constitutional-v1"),
        evidence_admitted: worker_record.is_some(),
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch,
        signals,
    }
}

/// Avalia o veredito constitucional canônico e registra o resultado no log evidencial em modo
/// fail-closed antes de liberar a execução.
fn authorize_and_log(
    enforcer: &ConstitutionalEnforcer,
    ctx: &ConstitutionalContext<'_>,
    client: &Arc<dyn EvidentialLogClient>,
) -> Result<Vec<ArkheInvariant>, String> {
    match enforcer.evaluate(ctx) {
        ConstitutionalVerdict::Allowed {
            checked_invariants, ..
        } => {
            let payload = serde_json::json!({
                "event": "kernel.authorize",
                "operation_id": hex::encode(ctx.intent.operation_id().0),
                "operation_class": ctx.operation_class,
                "verdict": "allowed",
                "checked_count": checked_invariants.len(),
            })
            .to_string()
            .into_bytes();
            client
                .append(payload)
                .map_err(|e| format!("evidential log failed closed: {e}"))?;
            Ok(checked_invariants)
        }
        ConstitutionalVerdict::Denied {
            violated_invariant,
            outcome,
            reason,
            ..
        } => {
            let payload = serde_json::json!({
                "event": "kernel.authorize",
                "operation_id": hex::encode(ctx.intent.operation_id().0),
                "verdict": "denied",
                "violated_invariant": violated_invariant.id(),
                "outcome": outcome,
                "reason": reason,
            })
            .to_string()
            .into_bytes();
            let _ = client.append(payload);
            Err(reason)
        }
    }
}

/// Executa um efeito protegido apenas após registrar intenção e conclusão no log evidencial
/// em modo fail-closed.
fn execute_with_evidential_log<F>(
    intent: &WorkIntent,
    required_capability: &str,
    granted_capabilities: &BTreeSet<&str>,
    governance_approved: bool,
    client: &Arc<dyn EvidentialLogClient>,
    effect: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
{
    if !granted_capabilities.contains(required_capability) {
        let payload = serde_json::json!({
            "event": "executor.denied",
            "operation_id": hex::encode(intent.operation_id().0),
            "missing_capability": required_capability,
        })
        .to_string()
        .into_bytes();
        client
            .append(payload)
            .map_err(|e| format!("evidential log failed closed: {e}"))?;
        return Err(format!("missing capability: {required_capability}"));
    }

    if OperationClass::from_intent_type(&intent.intent_type) == OperationClass::GovernanceRelease
        && !governance_approved
    {
        return Err("governance approval hook rejected GovernanceRelease".into());
    }

    let intent_payload = serde_json::json!({
        "event": "executor.intent",
        "operation_id": hex::encode(intent.operation_id().0),
        "capability": required_capability,
    })
    .to_string()
    .into_bytes();
    client
        .append(intent_payload)
        .map_err(|e| format!("evidential log failed closed: {e}"))?;

    effect()?;

    let completed_payload = serde_json::json!({
        "event": "executor.completed",
        "operation_id": hex::encode(intent.operation_id().0),
    })
    .to_string()
    .into_bytes();
    client
        .append(completed_payload)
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

    // Confirma que os cinco verificadores de domínio canônicos juntos cobrem os 18 invariantes.
    let domain_verifiers: Vec<Arc<dyn ConstitutionalVerifier>> = vec![
        Arc::new(TcbEpistemicVerifier),
        Arc::new(ConfinementVerifier::new()),
        Arc::new(EpistemicEconomicVerifier),
        Arc::new(GovernanceGateVerifier),
        Arc::new(AntiExpansionVerifier),
    ];
    let mut union = BTreeSet::new();
    for verifier in &domain_verifiers {
        assert!(!verifier.covered_invariants().is_empty());
        for inv in verifier.covered_invariants() {
            union.insert(*inv);
        }
    }
    assert_eq!(union, expected);

    let mut class_union = BTreeSet::new();
    for class in [
        OperationClass::ReadOnly,
        OperationClass::StateMutation,
        OperationClass::EconomicEffect,
        OperationClass::GovernanceRelease,
        OperationClass::AutonomousExpansion,
    ] {
        let applicable = applicable_invariants(class);
        assert!(!applicable.is_empty());
        for inv in applicable {
            class_union.insert(*inv);
        }
    }
    assert_eq!(class_union, expected);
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
        let desc_key = format!("invariant.{}.description", inv.id());

        assert!(
            arkhe_l10n::contains_key(&title_key),
            "chave ausente em arkhe-l10n: {title_key}"
        );
        assert!(
            arkhe_l10n::contains_key(&desc_key),
            "chave ausente em arkhe-l10n: {desc_key}"
        );

        let title_entry = catalog
            .get(&title_key)
            .and_then(|v| v.as_str())
            .expect("título ausente em locales/pt-BR.json");
        let desc_entry = catalog
            .get(&desc_key)
            .and_then(|v| v.as_str())
            .expect("descrição ausente em locales/pt-BR.json");

        assert_eq!(inv.title(), title_entry);
        assert_eq!(inv.description(), desc_entry);
        assert_eq!(
            arkhe_l10n::t_for(arkhe_l10n::Locale::PtBr, &title_key),
            title_entry
        );
        assert_eq!(
            arkhe_l10n::t_for(arkhe_l10n::Locale::PtBr, &desc_key),
            desc_entry
        );

        let en_title = arkhe_l10n::t_for(arkhe_l10n::Locale::EnUs, &title_key);
        let en_desc = arkhe_l10n::t_for(arkhe_l10n::Locale::EnUs, &desc_key);
        assert!(!en_title.is_empty() && en_title != title_key);
        assert!(!en_desc.is_empty() && en_desc != desc_key);
    }
}

#[test]
fn empty_gate_denies() {
    let enforcer = ConstitutionalEnforcer::new();
    let intent = make_work_intent(WorkIntentType::DraftDocument, b"empty-gate", 10, b"p");
    let ctx = make_context(&intent, None, Some(10), verified_signals());
    assert!(matches!(
        enforcer.evaluate(&ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe03,
            outcome: VerificationOutcome::Inconclusive,
            ..
        }
    ));
}

#[test]
fn executor_requires_matching_capability_and_proof_token() {
    let enforcer = default_constitutional_enforcer();
    let client: Arc<dyn EvidentialLogClient> = LocalDevSimulatorClient::new_arc();

    let intent = make_work_intent(WorkIntentType::Implement, b"cap-mismatch", 10, b"state");
    let worker = make_worker_record(&intent, "exec-cap-1");

    // Sem capacidade concedida no contexto constitucional, INV-ARKHE-04 falha fechado.
    let mut no_cap_ctx = make_context(&intent, Some(&worker), Some(10), verified_signals());
    no_cap_ctx.capability_granted = false;
    assert!(matches!(
        enforcer.evaluate(&no_cap_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe04,
            outcome: VerificationOutcome::Fail,
            ..
        }
    ));

    // Com capacidade válida no contexto, o enforcer autoriza, mas o executor bloqueia
    // se a capacidade exigida ("admin") não estiver presente no conjunto concedido ("write").
    let valid_ctx = make_context(&intent, Some(&worker), Some(10), verified_signals());
    authorize_and_log(&enforcer, &valid_ctx, &client)
        .expect("enforcer deve autorizar mutação válida quando capacidade é concedida");

    let granted = BTreeSet::from(["write"]);
    assert!(
        execute_with_evidential_log(&intent, "admin", &granted, true, &client, || Ok(())).is_err()
    );
}

#[test]
fn kernel_default_autonomy_limits_are_fail_closed() {
    let enforcer = default_constitutional_enforcer();

    // Operações consequenciais sem WorkerExecutionRecord admitido devem falhar fechado.
    for intent_type in [
        WorkIntentType::Implement,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let intent = make_work_intent(intent_type, b"default-fail-closed", 10, b"payload");
        let ctx = make_context(&intent, None, Some(10), verified_signals());
        assert!(
            matches!(
                enforcer.evaluate(&ctx),
                ConstitutionalVerdict::Denied { .. }
            ),
            "operação consequencial sem WER admitido deve ser negada"
        );
    }

    // Com emergency_stop_active ou policy_allowed = false, até ReadOnly falha fechado.
    let ro_intent = make_work_intent(WorkIntentType::DraftDocument, b"ro-stop", 10, b"ro");
    let mut stop_ctx = make_context(&ro_intent, None, Some(10), verified_signals());
    stop_ctx.emergency_stop_active = true;
    assert!(matches!(
        enforcer.evaluate(&stop_ctx),
        ConstitutionalVerdict::Denied { .. }
    ));

    // ReadOnly com política permitida e sem emergência é autorizado.
    for ro_type in [
        WorkIntentType::DraftDocument,
        WorkIntentType::QueryKnowledgeBase,
        WorkIntentType::Simulate,
    ] {
        let intent = make_work_intent(ro_type, b"ro-ok", 10, b"ro");
        let ctx = make_context(&intent, None, Some(10), verified_signals());
        assert!(enforcer.evaluate(&ctx).is_allowed());
    }
}

#[test]
fn kernel_denies_when_gate_rejects_action() {
    let mut enforcer = default_constitutional_enforcer();
    enforcer.register(Arc::new(AlwaysDenyVerifier));

    let intent = make_work_intent(WorkIntentType::QueryKnowledgeBase, b"deny-gate", 10, b"q");
    let ctx = make_context(&intent, None, Some(10), verified_signals());
    assert!(matches!(
        enforcer.evaluate(&ctx),
        ConstitutionalVerdict::Denied {
            outcome: VerificationOutcome::Fail,
            ..
        }
    ));
}

#[test]
fn kernel_authorized_action_executes_effect() {
    let enforcer = default_constitutional_enforcer();
    let client: Arc<dyn EvidentialLogClient> = LocalDevSimulatorClient::new_arc();

    let intent = make_work_intent(WorkIntentType::Implement, b"exec-effect-1", 10, b"mutation");
    let worker = make_worker_record(&intent, "exec-effect-wer-1");
    let ctx = make_context(&intent, Some(&worker), Some(10), verified_signals());

    let checked = authorize_and_log(&enforcer, &ctx, &client)
        .expect("mutação com prova canônica válida deve ser autorizada");
    assert_eq!(
        checked.len(),
        applicable_invariants(OperationClass::StateMutation).len()
    );
    assert_ne!(intent.digest(), Digest32::ZERO);
    assert_ne!(intent.operation_id(), Digest32::ZERO);

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_ref = Arc::clone(&counter);
    let granted = BTreeSet::from(["write"]);
    assert!(
        execute_with_evidential_log(&intent, "write", &granted, true, &client, move || {
            counter_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .is_ok()
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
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
fn rsi_rejects_unapproved_evidence() {
    let enforcer = default_constitutional_enforcer();

    // Evidência não admitida falha em INV-ARKHE-08.
    let unadmitted_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-unapproved",
        10,
        b"verified-model-weights-v1",
    );
    let unadmitted_worker = make_worker_record(&unadmitted_intent, "rsi-wer-1");
    let mut unadmitted = make_context(
        &unadmitted_intent,
        Some(&unadmitted_worker),
        Some(10),
        verified_signals(),
    );
    unadmitted.evidence_admitted = false;
    assert!(matches!(
        enforcer.evaluate(&unadmitted),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // Self-check reprovado falha em INV-ARKHE-08.
    let bad_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-bad-self-check",
        10,
        b"verified-model-weights-v1",
    );
    let bad_worker = make_worker_record(&bad_intent, "rsi-wer-2");
    let bad_signals = ConstitutionalSignals {
        worker_self_check_passed: false,
        ..verified_signals()
    };
    let bad_self_check = make_context(&bad_intent, Some(&bad_worker), Some(10), bad_signals);
    assert!(matches!(
        enforcer.evaluate(&bad_self_check),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // Evidência admitida e aprovada é autorizada.
    let approved_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"rsi-approved",
        10,
        b"verified-model-weights-v1",
    );
    let approved_worker = make_worker_record(&approved_intent, "rsi-wer-3");
    let approved = make_context(
        &approved_intent,
        Some(&approved_worker),
        Some(10),
        verified_signals(),
    );
    assert!(enforcer.evaluate(&approved).is_allowed());
}

#[test]
fn rsi_constitutional_update_requires_independent_quorum_and_blocks_replay() {
    let enforcer = strict_constitutional_enforcer(2);
    let intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"constitutional-amendment-v2",
        10,
        b"amendment-bytes",
    );
    let worker = make_worker_record(&intent, "rsi-quorum-wer-1");

    // Sem verificação independente (INV-ARKHE-14), a atualização constitucional é negada.
    // Usa uma intenção separada para não consumir o operation_id do teste positivo no diário.
    let unverified_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"constitutional-amendment-v2-unverified",
        10,
        b"amendment-bytes",
    );
    let unverified_worker = make_worker_record(&unverified_intent, "rsi-quorum-wer-0");
    let no_quorum_signals = ConstitutionalSignals {
        independent_verification_present: false,
        ..verified_signals()
    };
    let no_quorum_ctx = make_context(
        &unverified_intent,
        Some(&unverified_worker),
        Some(10),
        no_quorum_signals,
    );
    assert!(matches!(
        enforcer.evaluate(&no_quorum_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe14,
            ..
        }
    ));

    // Primeira submissão com verificação independente é autorizada.
    let valid_ctx = make_context(&intent, Some(&worker), Some(10), verified_signals());
    assert!(enforcer.evaluate(&valid_ctx).is_allowed());

    // Replay da mesma atualização constitucional falha em INV-ARKHE-07.
    assert!(matches!(
        enforcer.evaluate(&valid_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));
}

/// Testes comportamentais positivos e negativos ponta a ponta para todos os 18 invariantes
/// constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) atravessando `default_constitutional_enforcer`
/// e os cinco verificadores de domínio canônicos de `arkhe-kernel`.
#[test]
fn end_to_end_runtime_enforcement_of_all_18_arkhe_invariants() {
    let enforcer = strict_constitutional_enforcer(2);
    let client: Arc<dyn EvidentialLogClient> = LocalDevSimulatorClient::new_arc();
    let executed = Arc::new(AtomicUsize::new(0));
    let granted = BTreeSet::from(["write", "net", "model.update"]);

    // --- INV-ARKHE-01: Autoridade Determinística do Kernel ---
    let inv01_intent = make_work_intent(WorkIntentType::Implement, b"inv01-neg", 10, b"inv01");
    let inv01_wer = make_worker_record(&inv01_intent, "wer-inv01");
    let inv01_signals = ConstitutionalSignals {
        authority_origin: AuthorityOrigin::UntrustedCognition,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv01_intent,
            Some(&inv01_wer),
            Some(10),
            inv01_signals
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe01,
            outcome: VerificationOutcome::Fail,
            ..
        }
    ));

    // --- INV-ARKHE-02: Resultados Discretos de Verificação (Inconclusive e não-discreto falham fechado) ---
    let inv02_intent = make_work_intent(WorkIntentType::DraftDocument, b"inv02-neg", 10, b"inv02");
    let inv02_signals = ConstitutionalSignals {
        discrete_outcomes_only: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(&inv02_intent, None, Some(10), inv02_signals)),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe02,
            outcome: VerificationOutcome::Fail,
            ..
        }
    ));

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
    assert!(matches!(
        inc_enforcer.evaluate(&make_context(
            &inv02_intent,
            None,
            Some(10),
            verified_signals(),
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe02,
            outcome: VerificationOutcome::Inconclusive,
            ..
        }
    ));

    // --- INV-ARKHE-03: Fail-Closed por Padrão (cobertura incompleta ou política negada) ---
    let mut partial_enforcer = ConstitutionalEnforcer::new();
    partial_enforcer.register(Arc::new(TcbEpistemicVerifier));
    let inv03_intent = make_work_intent(WorkIntentType::Implement, b"inv03-neg", 10, b"inv03");
    let inv03_wer = make_worker_record(&inv03_intent, "wer-inv03");
    assert!(matches!(
        partial_enforcer.evaluate(&make_context(
            &inv03_intent,
            Some(&inv03_wer),
            Some(10),
            verified_signals(),
        )),
        ConstitutionalVerdict::Denied {
            outcome: VerificationOutcome::Inconclusive,
            ..
        }
    ));

    let mut denied_policy_ctx = make_context(
        &inv03_intent,
        Some(&inv03_wer),
        Some(10),
        verified_signals(),
    );
    denied_policy_ctx.policy_allowed = false;
    assert!(matches!(
        enforcer.evaluate(&denied_policy_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe03,
            ..
        }
    ));

    // --- INV-ARKHE-04: Isolamento Explícito de Capacidades ---
    let inv04_intent = make_work_intent(WorkIntentType::Implement, b"inv04-neg", 10, b"inv04");
    let inv04_wer = make_worker_record(&inv04_intent, "wer-inv04");
    let mut inv04_ctx = make_context(
        &inv04_intent,
        Some(&inv04_wer),
        Some(10),
        verified_signals(),
    );
    inv04_ctx.capability_granted = false;
    assert!(matches!(
        enforcer.evaluate(&inv04_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe04,
            ..
        }
    ));

    // --- INV-ARKHE-05: Observação ≠ Prova ≠ Decisão Política ---
    let inv05_intent = make_work_intent(WorkIntentType::Implement, b"inv05-neg", 10, b"inv05");
    let inv05_wer = make_worker_record(&inv05_intent, "wer-inv05");
    let inv05_signals = ConstitutionalSignals {
        epistemic_class: EpistemicClass::Observation,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv05_intent,
            Some(&inv05_wer),
            Some(10),
            inv05_signals
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe05,
            ..
        }
    ));

    // --- INV-ARKHE-06: Hashing Canônico Endereçado por Conteúdo ---
    let inv06_intent = make_work_intent(WorkIntentType::Implement, b"inv06-neg", 10, b"inv06");
    let inv06_wer = make_worker_record(&inv06_intent, "wer-inv06");
    let inv06_signals = ConstitutionalSignals {
        canonical_hashing_valid: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv06_intent,
            Some(&inv06_wer),
            Some(10),
            inv06_signals
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe06,
            ..
        }
    ));

    // --- INV-ARKHE-07 & INV-ARKHE-08: Diário de Idempotência e WorkerExecutionRecord ---
    let inv08_intent =
        make_work_intent(WorkIntentType::Implement, b"inv08-selfcheck", 10, b"inv08");
    let inv08_wer = make_worker_record(&inv08_intent, "wer-inv08");
    let inv08_signals = ConstitutionalSignals {
        worker_self_check_passed: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv08_intent,
            Some(&inv08_wer),
            Some(10),
            inv08_signals
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    let inv08_unadmitted_intent = make_work_intent(
        WorkIntentType::Implement,
        b"inv08-unadmitted",
        10,
        b"inv08u",
    );
    let inv08_unadmitted_wer = make_worker_record(&inv08_unadmitted_intent, "wer-inv08-u");
    let mut inv08_unadmitted_ctx = make_context(
        &inv08_unadmitted_intent,
        Some(&inv08_unadmitted_wer),
        Some(10),
        verified_signals(),
    );
    inv08_unadmitted_ctx.evidence_admitted = false;
    assert!(matches!(
        enforcer.evaluate(&inv08_unadmitted_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe08,
            ..
        }
    ));

    // StateMutation positivo: passa INV-01..10, 13, 16 e executa exatamente uma vez.
    let valid_write = make_work_intent(WorkIntentType::Implement, b"inv07-pos", 10, b"valid-write");
    let valid_write_wer = make_worker_record(&valid_write, "wer-inv07-pos");
    let valid_write_ctx = make_context(
        &valid_write,
        Some(&valid_write_wer),
        Some(10),
        verified_signals(),
    );
    authorize_and_log(&enforcer, &valid_write_ctx, &client)
        .expect("StateMutation válida deve ser autorizada");
    let exec_ref = Arc::clone(&executed);
    execute_with_evidential_log(&valid_write, "write", &granted, true, &client, move || {
        exec_ref.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .expect("executor deve aplicar mutação autorizada");
    assert_eq!(executed.load(Ordering::SeqCst), 1);

    // INV-ARKHE-07 negativo: replay do mesmo operation_id é rejeitado.
    assert!(matches!(
        enforcer.evaluate(&valid_write_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));

    // --- INV-ARKHE-09: Vínculo Criptográfico Pacote-Hash ---
    let inv09_intent = make_work_intent(WorkIntentType::Implement, b"inv09-neg", 10, b"good-pkg");
    let mut inv09_wer = make_worker_record(&inv09_intent, "wer-inv09");
    inv09_wer.output_digest = Digest32::blake3(b"AKG:TEST:PARAMS:v1\0", b"tampered-pkg");
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv09_intent,
            Some(&inv09_wer),
            Some(10),
            verified_signals(),
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe09,
            ..
        }
    ));

    let inv09_flag_intent =
        make_work_intent(WorkIntentType::ReleaseSoftware, b"inv09-flag", 10, b"pkg");
    let inv09_flag_wer = make_worker_record(&inv09_flag_intent, "wer-inv09-flag");
    let inv09_signals = ConstitutionalSignals {
        package_hash_verified: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv09_flag_intent,
            Some(&inv09_flag_wer),
            Some(10),
            inv09_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe09,
            ..
        }
    ));

    // --- INV-ARKHE-10: Época Delimitada e Frescor Temporal ---
    let stale_intent = make_work_intent(WorkIntentType::ApproveExpense, b"inv10-stale", 5, b"net");
    let stale_wer = make_worker_record(&stale_intent, "wer-inv10-stale");
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &stale_intent,
            Some(&stale_wer),
            Some(10),
            verified_signals(),
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe10,
            ..
        }
    ));

    let future_intent =
        make_work_intent(WorkIntentType::ApproveExpense, b"inv10-future", 99, b"net");
    let future_wer = make_worker_record(&future_intent, "wer-inv10-future");
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &future_intent,
            Some(&future_wer),
            Some(10),
            verified_signals(),
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe10,
            ..
        }
    ));

    // --- INV-ARKHE-11: Não-Substituibilidade de Segurança Econômica e Epistêmica ---
    let inv11a_intent = make_work_intent(
        WorkIntentType::ApproveExpense,
        b"inv11-econ-sub",
        10,
        b"econ",
    );
    let inv11a_wer = make_worker_record(&inv11a_intent, "wer-inv11a");
    let inv11a_signals = ConstitutionalSignals {
        substitutes_economic_bond_for_proof: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv11a_intent,
            Some(&inv11a_wer),
            Some(10),
            inv11a_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe11,
            ..
        }
    ));

    let inv11b_intent =
        make_work_intent(WorkIntentType::ApproveExpense, b"inv11-ep-sub", 10, b"econ");
    let inv11b_wer = make_worker_record(&inv11b_intent, "wer-inv11b");
    let inv11b_signals = ConstitutionalSignals {
        treats_epistemic_proof_as_economic_security: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv11b_intent,
            Some(&inv11b_wer),
            Some(10),
            inv11b_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe11,
            ..
        }
    ));

    // --- INV-ARKHE-12: Independência da Compensação ---
    let inv12a_intent =
        make_work_intent(WorkIntentType::ApproveExpense, b"inv12-comp", 10, b"econ");
    let inv12a_wer = make_worker_record(&inv12a_intent, "wer-inv12a");
    let inv12a_signals = ConstitutionalSignals {
        validity_depends_on_compensation: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv12a_intent,
            Some(&inv12a_wer),
            Some(10),
            inv12a_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe12,
            ..
        }
    ));

    let inv12b_intent = make_work_intent(
        WorkIntentType::ApproveExpense,
        b"inv12-entitle",
        10,
        b"econ",
    );
    let inv12b_wer = make_worker_record(&inv12b_intent, "wer-inv12b");
    let inv12b_signals = ConstitutionalSignals {
        auto_grants_economic_entitlement: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv12b_intent,
            Some(&inv12b_wer),
            Some(10),
            inv12b_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe12,
            ..
        }
    ));

    // --- INV-ARKHE-13: Evidência Persistentemente Referenciável e Suficiência Contextual ---
    let inv13_intent = make_work_intent(WorkIntentType::ApproveExpense, b"inv13-ctx", 10, b"econ");
    let inv13_wer = make_worker_record(&inv13_intent, "wer-inv13");
    let inv13_signals = ConstitutionalSignals {
        evidence_context_sufficient: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv13_intent,
            Some(&inv13_wer),
            Some(10),
            inv13_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe13,
            ..
        }
    ));

    // EconomicEffect positivo: passa INV-01..08, 10..13, 16 e executa.
    let valid_econ = make_work_intent(WorkIntentType::ApproveExpense, b"inv13-pos", 10, b"econ-ok");
    let valid_econ_wer = make_worker_record(&valid_econ, "wer-inv13-pos");
    authorize_and_log(
        &enforcer,
        &make_context(
            &valid_econ,
            Some(&valid_econ_wer),
            Some(10),
            verified_signals(),
        ),
        &client,
    )
    .expect("EconomicEffect válida deve ser autorizada");
    let exec_ref = Arc::clone(&executed);
    execute_with_evidential_log(&valid_econ, "net", &granted, true, &client, move || {
        exec_ref.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .expect("executor deve aplicar efeito econômico autorizado");
    assert_eq!(executed.load(Ordering::SeqCst), 2);

    // --- INV-ARKHE-14: Verificação Independente de Reparos / Quórum Constitucional ---
    let inv14_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv14-neg",
        10,
        b"amend-1",
    );
    let inv14_wer = make_worker_record(&inv14_intent, "wer-inv14");
    let inv14_signals = ConstitutionalSignals {
        independent_verification_present: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv14_intent,
            Some(&inv14_wer),
            Some(10),
            inv14_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe14,
            ..
        }
    ));

    // --- INV-ARKHE-15: Proibição de Autoenfraquecimento de Guardrails ---
    let inv15_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv15-neg",
        10,
        b"amend-w",
    );
    let inv15_wer = make_worker_record(&inv15_intent, "wer-inv15");
    let inv15_signals = ConstitutionalSignals {
        guardrail_weakening_detected: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv15_intent,
            Some(&inv15_wer),
            Some(10),
            inv15_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe15,
            ..
        }
    ));

    // --- INV-ARKHE-16: Aplicação Determinística Domina Confiança ---
    let inv16_intent = make_work_intent(WorkIntentType::Implement, b"inv16-neg", 10, b"inv16");
    let inv16_wer = make_worker_record(&inv16_intent, "wer-inv16");
    let inv16_signals = ConstitutionalSignals {
        confidence_override_requested: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv16_intent,
            Some(&inv16_wer),
            Some(10),
            inv16_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe16,
            ..
        }
    ));

    // --- INV-ARKHE-17: Adaptação Delimitada (Envelope Constitucional) ---
    let inv17_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"inv17-neg",
        10,
        b"amend-b",
    );
    let inv17_wer = make_worker_record(&inv17_intent, "wer-inv17");
    let inv17_signals = ConstitutionalSignals {
        within_constitutional_envelope: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv17_intent,
            Some(&inv17_wer),
            Some(10),
            inv17_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe17,
            ..
        }
    ));

    // GovernanceRelease positivo: passa INV-01..10, 13..17 e executa.
    let valid_release = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"amendment-valid",
        10,
        b"amendment-valid-bytes",
    );
    let valid_release_wer = make_worker_record(&valid_release, "wer-release-valid");
    let valid_release_ctx = make_context(
        &valid_release,
        Some(&valid_release_wer),
        Some(10),
        verified_signals(),
    );
    authorize_and_log(&enforcer, &valid_release_ctx, &client)
        .expect("GovernanceRelease válida deve ser autorizada");
    let exec_ref = Arc::clone(&executed);
    execute_with_evidential_log(
        &valid_release,
        "model.update",
        &granted,
        true,
        &client,
        move || {
            exec_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .expect("executor deve aplicar release constitucional autorizado");
    assert_eq!(executed.load(Ordering::SeqCst), 3);

    // Replay da mesma GovernanceRelease falha em INV-ARKHE-07.
    assert!(matches!(
        enforcer.evaluate(&valid_release_ctx),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe07,
            ..
        }
    ));

    // --- INV-ARKHE-18: Expansão Autônoma de Capacidades e Replicação Não Supervisionada Proibidas ---
    let inv18a_intent = make_work_intent(
        WorkIntentType::AgentRegistration,
        b"inv18-expand",
        10,
        b"expand",
    );
    let inv18a_wer = make_worker_record(&inv18a_intent, "wer-inv18a");
    let inv18a_signals = ConstitutionalSignals {
        autonomous_expansion_requested: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv18a_intent,
            Some(&inv18a_wer),
            Some(10),
            inv18a_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe18,
            ..
        }
    ));

    let inv18b_intent = make_work_intent(
        WorkIntentType::AgentRegistration,
        b"inv18-replicate",
        10,
        b"replicate",
    );
    let inv18b_wer = make_worker_record(&inv18b_intent, "wer-inv18b");
    let inv18b_signals = ConstitutionalSignals {
        unsupervised_replication_requested: true,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &inv18b_intent,
            Some(&inv18b_wer),
            Some(10),
            inv18b_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe18,
            ..
        }
    ));
}

#[test]
fn executor_blocks_model_update_without_governance_approval_hook() {
    let enforcer = default_constitutional_enforcer();
    let client: Arc<dyn EvidentialLogClient> = LocalDevSimulatorClient::new_arc();
    let granted = BTreeSet::from(["model.update"]);
    let counter = Arc::new(AtomicUsize::new(0));

    // Também valida bloqueio constitucional quando o sinal verificado pelo kernel indica
    // ausência de verificação independente.
    let flagged_intent = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"hook-signal-denied",
        10,
        b"hook-weights-0",
    );
    let flagged_wer = make_worker_record(&flagged_intent, "wer-hook-0");
    let kernel_signals = ConstitutionalSignals {
        independent_verification_present: false,
        ..verified_signals()
    };
    assert!(matches!(
        enforcer.evaluate(&make_context(
            &flagged_intent,
            Some(&flagged_wer),
            Some(10),
            kernel_signals,
        )),
        ConstitutionalVerdict::Denied {
            violated_invariant: ArkheInvariant::InvArkhe14,
            ..
        }
    ));

    // Mesmo após autorização constitucional, ausência do hook de governança bloqueia a execução.
    let intent_denied = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"hook-denied-weights",
        10,
        b"hook-denied",
    );
    let wer_denied = make_worker_record(&intent_denied, "wer-hook-1");
    authorize_and_log(
        &enforcer,
        &make_context(
            &intent_denied,
            Some(&wer_denied),
            Some(10),
            verified_signals(),
        ),
        &client,
    )
    .expect("enforcer constitucional autoriza ReleaseSoftware válido");

    let c1 = Arc::clone(&counter);
    assert!(execute_with_evidential_log(
        &intent_denied,
        "model.update",
        &granted,
        false,
        &client,
        move || {
            c1.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    )
    .is_err());
    assert_eq!(counter.load(Ordering::SeqCst), 0);

    // Com aprovação explícita do hook de governança, a execução é concluída.
    let intent_approved = make_work_intent(
        WorkIntentType::ReleaseSoftware,
        b"hook-approved-weights",
        10,
        b"hook-approved",
    );
    let wer_approved = make_worker_record(&intent_approved, "wer-hook-2");
    authorize_and_log(
        &enforcer,
        &make_context(
            &intent_approved,
            Some(&wer_approved),
            Some(10),
            verified_signals(),
        ),
        &client,
    )
    .expect("enforcer constitucional autoriza ReleaseSoftware válido");

    let c2 = Arc::clone(&counter);
    assert!(execute_with_evidential_log(
        &intent_approved,
        "model.update",
        &granted,
        true,
        &client,
        move || {
            c2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    )
    .is_ok());
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

#[test]
fn kernel_authorize_fails_closed_when_evidential_logging_fails() {
    let enforcer = default_constitutional_enforcer();
    let client: Arc<dyn EvidentialLogClient> =
        Arc::new(FailClosedErrorClient::new("evidential service unreachable"));

    let intent = make_work_intent(
        WorkIntentType::QueryKnowledgeBase,
        b"fail-log-auth",
        10,
        b"q",
    );
    let ctx = make_context(&intent, None, Some(10), verified_signals());

    let err = authorize_and_log(&enforcer, &ctx, &client)
        .expect_err("autorização deve falhar fechado quando o log evidencial falha");
    assert!(
        err.contains("evidential log failed closed"),
        "motivo inesperado de negação: {err}"
    );
}

#[test]
fn executor_run_fails_closed_without_applying_effect_when_evidential_logging_fails() {
    let enforcer = default_constitutional_enforcer();
    let ok_client: Arc<dyn EvidentialLogClient> = LocalDevSimulatorClient::new_arc();

    let intent = make_work_intent(WorkIntentType::Implement, b"fail-log-1", 10, b"payload");
    let worker = make_worker_record(&intent, "wer-fail-log-1");
    let ctx = make_context(&intent, Some(&worker), Some(10), verified_signals());
    authorize_and_log(&enforcer, &ctx, &ok_client)
        .expect("autorização deve suceder antes de testar falha no executor");

    let failing_client: Arc<dyn EvidentialLogClient> =
        Arc::new(FailClosedErrorClient::new("evidential service offline"));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let granted = BTreeSet::from(["write"]);

    let err = execute_with_evidential_log(
        &intent,
        "write",
        &granted,
        true,
        &failing_client,
        move || {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .expect_err("executor deve falhar fechado quando o log evidencial falha");
    assert!(
        err.contains("evidential log failed closed"),
        "erro inesperado: {err}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "efeito nunca deve ser aplicado quando o log evidencial falha"
    );
}

#[test]
fn tee_mtls_service_enforces_spiffe_pinned_attestation_witness_quorum_and_monotonic_clock() {
    use arkhe_evidence_client::{
        verify_records_against_anchor, EvidentialRecord, MtlsClientConfig, MtlsEvidentialLogClient,
        PinnedEnclaveTrust, SpiffeIdentity, TeePlatform, GENESIS_HASH,
    };
    use arkhe_evidence_service::{
        spawn_mtls_service, EnclaveSigner, InMemoryWitness, MtlsServerConfig, RemoteWitness,
        SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

    // 1. Emitir CA SPIFFE/SPIRE, certificado de servidor e certificado de workload cliente.
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let server_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/tee/sa/evidence-log").unwrap();
    let client_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/ops/sa/executor").unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(SanType::URI(server_spiffe.as_str().try_into().unwrap()));
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_params = CertificateParams::new(vec![]).unwrap();
    client_params
        .subject_alt_names
        .push(SanType::URI(client_spiffe.as_str().try_into().unwrap()));
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    // 2. Provisionar assinador de enclave TEE + quórum independente 2-de-3 de testemunhas.
    let att_root_sk = SigningKey::from_bytes(&[0x55; 32]);
    let measurement_hex = hex::encode([0x99u8; 48]);
    let signer = Arc::new(
        SealedEnclaveSigner::provision(TeePlatform::IntelTdx, &measurement_hex, &att_root_sk)
            .expect("provision enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::new("witness-eu-1", [0x11; 32]));
    let w2 = Arc::new(InMemoryWitness::new("witness-us-2", [0x22; 32]));
    let w3 = Arc::new(InMemoryWitness::new("witness-ap-3", [0x33; 32]));

    let pinned_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::IntelTdx,
        expected_measurement_hex: measurement_hex,
        attestation_root_public_key_hex: hex::encode(att_root_sk.verifying_key().to_bytes()),
        pinned_public_key_hex: signer.public_key_hex(),
        trusted_witnesses: vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        witness_quorum_threshold: 2,
        pinned_vendor_root_certs_der_hex: vec![],
    };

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
        TeeEvidentialService::open(wal_path, signer, Arc::clone(&quorum)).expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: server_cert.pem().into_bytes(),
            server_key_pem: server_key.serialize_pem().into_bytes(),
            client_ca_bundle_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client: Arc<dyn EvidentialLogClient> = Arc::new(
        MtlsEvidentialLogClient::new(MtlsClientConfig {
            endpoint: handle.endpoint(),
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

    let enforcer = strict_constitutional_enforcer(2);
    let granted = BTreeSet::from(["write"]);

    // Autorizar + Executar -> anexa 3 registros (kernel.authorize, executor.intent, executor.completed).
    let intent_1 = make_work_intent(WorkIntentType::Implement, b"daemon-audit-1", 10, b"audit-1");
    let wer_1 = make_worker_record(&intent_1, "wer-daemon-1");
    authorize_and_log(
        &enforcer,
        &make_context(&intent_1, Some(&wer_1), Some(10), verified_signals()),
        &client,
    )
    .expect("authorize");
    execute_with_evidential_log(&intent_1, "write", &granted, true, &client, || Ok(()))
        .expect("execute");

    // Negação de capacidade -> também registrada com timestamp monotônico do enclave (2 registros).
    let intent_deny = make_work_intent(
        WorkIntentType::Implement,
        b"daemon-audit-deny",
        10,
        b"audit-deny",
    );
    let wer_deny = make_worker_record(&intent_deny, "wer-daemon-deny");
    authorize_and_log(
        &enforcer,
        &make_context(&intent_deny, Some(&wer_deny), Some(10), verified_signals()),
        &client,
    )
    .expect("authorize");
    assert!(
        execute_with_evidential_log(&intent_deny, "admin", &granted, true, &client, || Ok(()))
            .is_err()
    );

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 5);
    for w in records.windows(2) {
        assert!(
            w[1].timestamp > w[0].timestamp,
            "enclave timestamps must be strictly monotonic"
        );
    }

    let anchored = quorum
        .latest_checkpoint()
        .expect("anchored checkpoint must exist");
    assert_eq!(anchored.tree_size, 5);
    anchored
        .verify_pinned(&pinned_trust)
        .expect("pinned ML-DSA-65 + attestation + witness quorum must verify");

    // Rejeitar checkpoint quando a chave pública fixada não corresponde.
    let mut wrong_key_trust = pinned_trust.clone();
    wrong_key_trust.pinned_public_key_hex = "00".repeat(1952);
    assert!(
        anchored.verify_pinned(&wrong_key_trust).is_err(),
        "checkpoint must be rejected when pinned ML-DSA-65 public key mismatches"
    );

    // Rejeitar checkpoint sem quórum de testemunhas.
    let mut no_witnesses = anchored.clone();
    no_witnesses.witness_cosignatures.truncate(1);
    assert!(
        no_witnesses.verify_pinned(&pinned_trust).is_err(),
        "checkpoint with < quorum witnesses must be rejected"
    );

    let proof = client
        .consistency_proof(anchored.tree_size, records.len() as u64)
        .expect("consistency proof");
    verify_records_against_anchor(&records, &anchored, &pinned_trust, Some(&proof))
        .expect("genuine records must verify against witness-quorum anchor");

    // 1. Registro adulterado deve ser rejeitado.
    let mut tampered = records.clone();
    tampered[1].payload.push(0xFF);
    assert!(
        verify_records_against_anchor(&tampered, &anchored, &pinned_trust, None).is_err(),
        "tampered record must be detected"
    );

    // 2. Registro removido/truncado deve ser rejeitado.
    let dropped = &records[..records.len() - 1];
    assert!(
        verify_records_against_anchor(dropped, &anchored, &pinned_trust, None).is_err(),
        "dropped record must be detected against external anchor"
    );

    // 3. Reescrita local completa a partir de GENESIS_HASH deve ser rejeitada.
    let mut forged = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..5u64 {
        let rec =
            EvidentialRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
        prev = rec.hash;
        forged.push(rec);
    }
    EvidentialRecord::verify_slice(&forged).expect("forged chain is internally self-consistent");
    assert!(
        verify_records_against_anchor(&forged, &anchored, &pinned_trust, None).is_err(),
        "rewritten chain from GENESIS_HASH must fail verification against external anchor"
    );

    // 4. Indisponibilidade do quórum de testemunhas (2 de 3 offline -> apenas 1 online < 2)
    // bloqueia autorização fail-closed.
    w1.set_online(false);
    w2.set_online(false);
    let outage_intent_1 = make_work_intent(
        WorkIntentType::Implement,
        b"daemon-audit-outage-1",
        10,
        b"outage-1",
    );
    let outage_wer_1 = make_worker_record(&outage_intent_1, "wer-outage-1");
    assert!(
        authorize_and_log(
            &enforcer,
            &make_context(
                &outage_intent_1,
                Some(&outage_wer_1),
                Some(10),
                verified_signals(),
            ),
            &client,
        )
        .is_err(),
        "witness quorum outage must fail-closed before authorization"
    );

    // 5. Desligamento do serviço de enclave bloqueia autorização fail-closed.
    w1.set_online(true);
    w2.set_online(true);
    handle.shutdown();
    let outage_intent_2 = make_work_intent(
        WorkIntentType::Implement,
        b"daemon-audit-outage-2",
        10,
        b"outage-2",
    );
    let outage_wer_2 = make_worker_record(&outage_intent_2, "wer-outage-2");
    assert!(
        authorize_and_log(
            &enforcer,
            &make_context(
                &outage_intent_2,
                Some(&outage_wer_2),
                Some(10),
                verified_signals(),
            ),
            &client,
        )
        .is_err(),
        "enclave outage must fail-closed"
    );
}
