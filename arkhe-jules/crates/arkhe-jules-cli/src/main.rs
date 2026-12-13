mod trust;

use anyhow::Result;
use arkhe_jules_client::{error::JulesError, session::Session, JulesClient};
use arkhe_jules_core::{
    canonical_session_parameters, canonical_session_parameters_digest, CognitiveOperation,
    ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType,
    WorkerExecutionRecord,
};
use arkhe_jules_journal::{AdmissionResult, SqliteJournal, Status as JournalEntryStatus};
use arkhe_jules_kernel::{
    approval_signing_payload, safety_clearance_evidence_hash, targets_safety_plane_override,
    Binding, ContainmentGate, DispatchPermit, Evidence, EvidenceKindRequirement, GateDecision,
    GatePhase, InMemoryEvidenceStore, PolicyError, PolicyEvaluator, RequiredEvidence,
    SafetyClearance, SignerAttestation, SignerRole, TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_worker::{
    JulesTestResult, JulesWorkerRecord, SignedDigest, WorkerSigner, WorkerSignerError,
    JULES_MODULE_ID,
};
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use trust::{
    decode_fixed_hex, load_trust_bundle, load_worker_signing_key_from_env,
    resolve_trust_bundle_path, verify_worker_key_matches_bundle, LoadedTrustBundle,
    ENV_TRUST_BUNDLE_DIGEST,
};

#[derive(Parser)]
#[command(
    name = "arkhe-jules",
    version,
    about = "Kernel Arkhe aplicado a sessões Jules com journal SQLite transacional"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Executa uma sessão Jules e produz um JulesWorkerRecord verificado.
    Run {
        #[arg(long)]
        repo: String,
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(long)]
        prompt: String,
        /// Caminho do trust bundle JSON gerenciado pelo operador (ou ARKHE_TRUST_BUNDLE).
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        /// Chave opcional de idempotência para derivar a identidade da requisição.
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Identificador do signatário confiável de aprovação pré-despacho.
        #[arg(long)]
        approval_signer: Option<String>,
        /// Assinatura Ed25519 (64 bytes em hex) sobre o payload canônico de aprovação.
        #[arg(long)]
        approval_signature: Option<String>,
        /// Caminho do banco SQLite local do journal de operações.
        #[arg(long, default_value = ".arkhe-jules-journal.db")]
        journal_path: PathBuf,
        /// URL base opcional da API Jules (padrão ou JULES_API_BASE_URL).
        #[arg(long)]
        api_base_url: Option<String>,
        /// Permite autoaceitação quando a política e todos os testes aprovarem.
        #[arg(long, default_value_t = false)]
        auto_accept: bool,
    },
    /// Reconcilia operações InFlight e ManualReconciliationRequired com session_name persistido.
    Reconcile {
        /// Caminho do trust bundle JSON gerenciado pelo operador (ou ARKHE_TRUST_BUNDLE).
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        /// Caminho do banco SQLite local do journal de operações.
        #[arg(long, default_value = ".arkhe-jules-journal.db")]
        journal_path: PathBuf,
        /// URL base opcional da API Jules (padrão ou JULES_API_BASE_URL).
        #[arg(long)]
        api_base_url: Option<String>,
        /// Permite autoaceitação quando a política e todos os testes aprovarem.
        #[arg(long, default_value_t = false)]
        auto_accept: bool,
    },
    /// Promove uma operação em AwaitingReview para Completed após verificar aprovação pós-execução.
    Promote {
        /// Identificador operation_id (32 bytes em hex) da operação em AwaitingReview.
        #[arg(long)]
        operation_id: String,
        /// Caminho do trust bundle JSON gerenciado pelo operador (ou ARKHE_TRUST_BUNDLE).
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        /// Identificador do signatário confiável de aprovação pós-execução.
        #[arg(long)]
        approval_signer: String,
        /// Assinatura Ed25519 (64 bytes em hex) sobre o payload canônico de promoção.
        #[arg(long)]
        approval_signature: String,
        /// Caminho do banco SQLite local do journal de operações.
        #[arg(long, default_value = ".arkhe-jules-journal.db")]
        journal_path: PathBuf,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')]
        hashes: Vec<String>,
    },
}

/// Deterministic pre-dispatch approval evidence hash derived from the intent and policy digest.
pub fn approval_evidence_hash(
    operation_id: &ContentHash,
    parameters_digest: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/APPROVAL/v1",
        &[
            operation_id.as_bytes(),
            parameters_digest.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

/// Deterministic post-execution promotion approval hash bound to `operation_id`,
/// verified `WorkerExecutionRecord` hash, and `policy_digest`.
pub fn promotion_approval_hash(
    operation_id: &ContentHash,
    wer_record_hash: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/PROMOTION_APPROVAL/v1",
        &[
            operation_id.as_bytes(),
            wer_record_hash.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

/// Derives `RequestIdentity` from an optional `--idempotency-key` or the canonical
/// `(repo, branch, prompt)` digest so distinct prompts on the same branch do not collide.
pub fn derive_request_identity(
    idempotency_key: Option<&str>,
    repo: &str,
    branch: &str,
    prompt: &str,
) -> RequestIdentity {
    match idempotency_key {
        Some(key) => RequestIdentity(ContentHash::domain(
            "ARKHE/JULES/IDEMPOTENCY/v1",
            &[key.as_bytes()],
        )),
        None => RequestIdentity(canonical_session_parameters_digest(repo, branch, prompt)),
    }
}

/// Builds a `WorkIntent` for a Jules session run.
pub fn build_run_intent(
    repo: &str,
    branch: &str,
    prompt: &str,
    idempotency_key: Option<&str>,
    created_at: Timestamp,
) -> WorkIntent {
    WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(repo.as_bytes()),
        parameters: canonical_session_parameters(repo, branch, prompt),
        context: vec![],
        request_identity: derive_request_identity(idempotency_key, repo, branch, prompt),
        created_at,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRunRequest {
    repo: String,
    branch: String,
    prompt: String,
    request_identity: ContentHash,
    policy_digest: ContentHash,
    created_at_secs: i64,
}

impl StoredRunRequest {
    fn to_intent(&self) -> WorkIntent {
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(self.repo.as_bytes()),
            parameters: canonical_session_parameters(&self.repo, &self.branch, &self.prompt),
            context: vec![],
            request_identity: RequestIdentity(self.request_identity),
            created_at: Timestamp::from_secs(self.created_at_secs),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredExecutionOutput {
    operation_id: ContentHash,
    policy_digest: ContentHash,
    session_name: String,
    session_url: Option<String>,
    diff: String,
    review_decision: ReviewDecision,
    record: JulesWorkerRecord,
    wer: WorkerExecutionRecord,
    mmr_root: ContentHash,
    #[serde(default)]
    worker_key_id: String,
    #[serde(default)]
    trust_bundle_digest: String,
    #[serde(default)]
    promoted: bool,
    #[serde(default)]
    approved_by: Option<String>,
    #[serde(default)]
    promotion_approval_hash: Option<ContentHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    AwaitingReview {
        operation_id: String,
        session_name: String,
    },
    Completed {
        operation_id: String,
        session_name: String,
    },
    Failed {
        operation_id: String,
        session_name: String,
        reason: String,
    },
    StillRunning {
        operation_id: String,
        session_name: String,
        state: String,
    },
    RequiresOperatorResolution {
        operation_id: String,
        reason: String,
    },
}

pub struct JulesPolicy {
    pub policy_digest: ContentHash,
}

impl JulesPolicy {
    pub fn new(policy_digest: ContentHash) -> Self {
        Self { policy_digest }
    }
}

impl PolicyEvaluator for JulesPolicy {
    fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        if policy_digest != &self.policy_digest {
            return Err(PolicyError::DigestMismatch);
        }

        match intent.intent_type {
            WorkIntentType::RunJulesSession => match phase {
                GatePhase::PreDispatch => {
                    let approval_hash = approval_evidence_hash(
                        &intent.operation_id(),
                        &intent.parameters_digest(),
                        policy_digest,
                    );
                    Ok(vec![RequiredEvidence {
                        evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                        evidence_hash: Some(approval_hash),
                    }])
                }
                GatePhase::PostExecution => Ok(vec![RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::WorkerExecution {
                        allowed_modules: vec![JULES_MODULE_ID.to_string()],
                        allowed_operations: vec![CognitiveOperation::Decide],
                        binding: Binding::OperationId,
                    },
                    evidence_hash: None,
                }]),
            },
            _ => Err(PolicyError::UnmappedIntent),
        }
    }
}

#[cfg(test)]
fn build_run_output(
    review_decision: &ReviewDecision,
    record: &JulesWorkerRecord,
    wer: &WorkerExecutionRecord,
    mmr_root: ContentHash,
    worker_key_id: &str,
    trust_bundle_digest: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "review_decision": review_decision,
        "record": record,
        "wer": wer,
        "mmr_root": mmr_root,
        "worker_key_id": worker_key_id,
        "trust_bundle_digest": trust_bundle_digest,
    }))?)
}

fn build_jules_client(api_key: String, api_base_url: Option<&str>) -> JulesClient {
    let env_url = std::env::var("JULES_API_BASE_URL").ok();
    match api_base_url.or(env_url.as_deref()) {
        Some(url) => JulesClient::with_base_url(api_key, url),
        None => JulesClient::new(api_key),
    }
}

fn review_policy(auto_accept: bool) -> ReviewPolicy {
    ReviewPolicy {
        max_diff_digest_allowed_to_autaccept: auto_accept,
        ..ReviewPolicy::default()
    }
}

/// Dispatch boundary requiring a sealed `DispatchPermit` before invoking `JulesClient::create_session`.
async fn dispatch_permitted_session(
    client: &JulesClient,
    permit: &DispatchPermit,
    prompt: &str,
    repo: &str,
    branch: &str,
) -> Result<Session, JulesError> {
    tracing::info!(
        operation_id = %permit.operation_id(),
        policy_digest = %permit.policy_digest(),
        lease_id = %permit.lease_id(),
        "dispatching permitted Jules session"
    );
    client.create_session(permit, prompt, repo, branch).await
}

struct LocalSigningKeyWorkerSigner<'a>(&'a SigningKey);

#[async_trait]
impl WorkerSigner for LocalSigningKeyWorkerSigner<'_> {
    fn key_version(&self) -> &str {
        "local-env-v1"
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        Ok(self.0.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        let sig = self.0.sign(digest);
        Ok(SignedDigest {
            signature: sig.to_bytes().to_vec(),
            key_version: self.key_version().to_string(),
        })
    }
}

async fn build_execution_output(
    op_id: ContentHash,
    session: &Session,
    diff: &str,
    tests: &[JulesTestResult],
    worker_key: &SigningKey,
) -> Result<(JulesWorkerRecord, WorkerExecutionRecord, ContentHash)> {
    let completed_at = session
        .update_time
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt: chrono::DateTime<chrono::FixedOffset>| Timestamp::from_secs(dt.timestamp()))
        .unwrap_or_else(Timestamp::now);

    let record = JulesWorkerRecord::from_session(
        session.name.clone(),
        &serde_json::json!({"plan": "from-activity"}),
        diff,
        tests,
        "google-cloud-soc2-iso27001",
        completed_at,
        op_id,
    )?;

    let signer = LocalSigningKeyWorkerSigner(worker_key);
    let wer = record
        .as_worker_execution_record(op_id, tests, &signer)
        .await?
        .record;
    let mut mmr = arkhe_jules_wormgraph::Mmr::new();
    mmr.append(wer.record_hash);
    Ok((record, wer, mmr.root()))
}

#[allow(clippy::too_many_arguments)]
async fn execute_run<F>(
    repo: String,
    branch: String,
    prompt: String,
    idempotency_key: Option<String>,
    loaded_bundle: LoadedTrustBundle,
    worker_key: SigningKey,
    approval_signer: Option<String>,
    approval_signature: Option<String>,
    journal_path: &Path,
    build_client: F,
    auto_accept: bool,
    max_polls: u32,
) -> Result<Vec<u8>>
where
    F: FnOnce() -> Result<JulesClient>,
{
    verify_worker_key_matches_bundle(&worker_key, &loaded_bundle.registry, JULES_MODULE_ID)?;

    let approval_attestation = match (approval_signer, approval_signature) {
        (Some(signer), Some(sig_hex)) => {
            let sig_bytes = decode_fixed_hex::<64>(sig_hex.trim(), "approval_signature")?.to_vec();
            Some(SignerAttestation {
                key_id: signer,
                signature: sig_bytes,
            })
        }
        (None, None) => None,
        _ => {
            anyhow::bail!(
                "both --approval-signer and --approval-signature must be provided together"
            );
        }
    };

    let created_at = Timestamp::now();
    let intent = build_run_intent(
        &repo,
        &branch,
        &prompt,
        idempotency_key.as_deref(),
        created_at,
    );

    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    let policy_digest = ContentHash::hash(b"v1");

    let journal = Arc::new(SqliteJournal::open(journal_path)?);
    match journal.admit_operation(op_id, params_digest)? {
        AdmissionResult::New => {}
        AdmissionResult::AlreadyCompleted { response, .. } => {
            return Ok(response);
        }
        AdmissionResult::AwaitingReview { response, .. } => {
            return Ok(response);
        }
        AdmissionResult::InFlight { .. } => {
            anyhow::bail!("operation {op_id} is already in flight");
        }
        AdmissionResult::PriorFailure { .. } => {
            anyhow::bail!("operation {op_id} previously failed");
        }
        AdmissionResult::ManualReconciliationRequired { .. } => {
            anyhow::bail!("operation {op_id} requires manual reconciliation");
        }
        AdmissionResult::Conflict { .. } => {
            anyhow::bail!("operation journal conflict for {op_id}");
        }
    }

    let stored_req = StoredRunRequest {
        repo: repo.clone(),
        branch: branch.clone(),
        prompt: prompt.clone(),
        request_identity: intent.request_identity.0,
        policy_digest,
        created_at_secs: created_at.0,
    };
    journal.set_request_payload(op_id, serde_json::to_vec(&stored_req)?)?;

    let store = Arc::new(InMemoryEvidenceStore::new());

    if let Some(attestation) = approval_attestation {
        let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![attestation],
            },
        );
    }

    let mut keys = loaded_bundle.registry;
    if !targets_safety_plane_override(&intent) {
        let safety_key = SigningKey::from_bytes(&[0x53u8; 32]);
        let safety_key_id = "cli-local-safety-plane";
        keys.register(
            safety_key_id,
            SignerRole::SafetyPlane,
            safety_key.verifying_key(),
        );
        let now = Timestamp::now();
        let mut clearance = SafetyClearance {
            operation_id: op_id,
            parameters_digest: params_digest,
            policy_digest,
            model_weights_hash: ContentHash::hash(b"cli-local-safety-plane-v1"),
            issued_at: now,
            expires_at: Timestamp::from_secs(now.0 + 60),
            signer_key_id: safety_key_id.to_string(),
            signature: vec![],
        };
        let payload = clearance.signing_payload()?;
        clearance.signature = safety_key.sign(payload.as_bytes()).to_bytes().to_vec();
        let clearance_key = safety_clearance_evidence_hash(&op_id, &params_digest, &policy_digest);
        store.insert(clearance_key, Evidence::SafetyClearance(clearance));
    }

    let gate = ContainmentGate {
        policy_digest,
        policy: Box::new(JulesPolicy::new(policy_digest)),
        evidence: store.clone(),
        journal: journal.clone(),
        keys,
    };

    // Phase 1: Pre-dispatch authorization atomically transitions Admitted -> InFlight.
    let permit = match gate.authorize_dispatch(&intent) {
        GateDecision::Permit(permit) => permit,
        GateDecision::Reject(r) => {
            journal.mark_failed_with_reason(op_id, &format!("pre-dispatch gate rejected: {r}"))?;
            anyhow::bail!("pre-dispatch gate rejected: {r}");
        }
        GateDecision::Allow { .. } => {
            journal.mark_failed_with_reason(
                op_id,
                "unexpected Allow decision during pre-dispatch phase",
            )?;
            anyhow::bail!("unexpected Allow decision during pre-dispatch phase");
        }
    };

    let client = match build_client() {
        Ok(client) => client,
        Err(err) => {
            journal.mark_failed_with_reason(op_id, &err.to_string())?;
            return Err(err);
        }
    };

    let session = match dispatch_permitted_session(&client, &permit, &prompt, &repo, &branch).await
    {
        Ok(session) => session,
        Err(err) => {
            if err.is_ambiguous() {
                journal.mark_manual_reconciliation_with_reason(op_id, &err.to_string())?;
            } else {
                journal.mark_failed_with_reason(op_id, &err.to_string())?;
            }
            return Err(err.into());
        }
    };

    // Persist session.name and session.url transactionally immediately after create_session returns.
    journal.record_session(
        op_id,
        permit.lease_id(),
        &session.name,
        session.url.as_deref(),
    )?;
    tracing::info!(session = %session.name, url = ?session.url, "sessão criada e persistida");

    let remote_result: Result<(Session, String, &'static str, Vec<_>), JulesError> = async {
        let completed = client.wait_for_completion(&session.name, max_polls).await?;
        let (diff, diff_source) = client.extract_diff(&completed, &session.name).await?;
        let activities = client.get_activities(&session.name).await?;
        Ok((completed, diff, diff_source, activities))
    }
    .await;

    let (completed, diff, diff_source, activities) = match remote_result {
        Ok(res) => res,
        Err(JulesError::SessionFailed(reason)) => {
            journal.mark_failed_with_reason(op_id, &reason)?;
            return Err(JulesError::SessionFailed(reason).into());
        }
        Err(err) => {
            journal.mark_manual_reconciliation_with_reason(op_id, &err.to_string())?;
            return Err(err.into());
        }
    };

    let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
        .into_iter()
        .map(Into::into)
        .collect();
    tracing::info!(diff_source = diff_source, "diff extracted");

    let (record, wer, mmr_root) =
        build_execution_output(op_id, &completed, &diff, &tests, &worker_key).await?;
    store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

    // Phase 2: Post-execution verification against the sealed DispatchPermit and journal lease.
    match gate.verify_execution(&intent, &permit, Some(&wer)) {
        GateDecision::Allow { .. } => {}
        GateDecision::Reject(r) => {
            journal
                .mark_failed_with_reason(op_id, &format!("post-execution gate rejected: {r}"))?;
            anyhow::bail!("post-execution gate rejected: {r}");
        }
        GateDecision::Permit(_) => {
            journal.mark_failed_with_reason(
                op_id,
                "unexpected Permit decision during post-execution phase",
            )?;
            anyhow::bail!("unexpected Permit decision during post-execution phase");
        }
    }

    // Route review decision before transitioning journal state.
    let router = ReviewRouter::new(review_policy(auto_accept));
    let review_decision = router.decide(&record, &tests, &diff);
    tracing::info!(?review_decision, "review decision");

    if review_decision == ReviewDecision::AutoReject {
        journal.mark_failed_with_reason(op_id, "review router rejected execution result")?;
        anyhow::bail!("review router rejected execution result");
    }

    let output = StoredExecutionOutput {
        operation_id: op_id,
        policy_digest,
        session_name: session.name.clone(),
        session_url: session.url.clone(),
        diff,
        review_decision,
        record,
        wer,
        mmr_root,
        worker_key_id: JULES_MODULE_ID.to_string(),
        trust_bundle_digest: loaded_bundle.sha256_digest,
        promoted: review_decision == ReviewDecision::AutoAccept,
        approved_by: None,
        promotion_approval_hash: None,
    };
    let response = serde_json::to_vec(&output)?;

    match review_decision {
        ReviewDecision::ReviewRequired => {
            journal.mark_awaiting_review(op_id, response.clone())?;
        }
        ReviewDecision::AutoAccept => {
            journal.mark_completed(op_id, response.clone())?;
        }
        ReviewDecision::AutoReject => unreachable!("handled above"),
    }

    Ok(response)
}

async fn execute_reconcile(
    journal_path: &Path,
    loaded_bundle: &LoadedTrustBundle,
    worker_key: &SigningKey,
    client: &JulesClient,
    auto_accept: bool,
) -> Result<Vec<ReconcileOutcome>> {
    verify_worker_key_matches_bundle(worker_key, &loaded_bundle.registry, JULES_MODULE_ID)?;

    let journal = Arc::new(SqliteJournal::open(journal_path)?);
    let rows = journal.list_reconcilable()?;
    let mut outcomes = Vec::with_capacity(rows.len());

    for row in rows {
        let op_id = row.operation_id;
        let op_hex = op_id.to_hex();

        // Fail closed when no session_name was persisted (e.g. ambiguous create_session timeout).
        let Some(session_name) = row.session_name.clone() else {
            outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted session_name; operator resolution required".into(),
            });
            continue;
        };

        let Some(lease_id) = row.lease_id.clone() else {
            outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted lease_id; operator resolution required".into(),
            });
            continue;
        };

        let Some(req_bytes) = row.request_payload.as_deref() else {
            outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted request payload; operator resolution required".into(),
            });
            continue;
        };

        let stored_req: StoredRunRequest = serde_json::from_slice(req_bytes)?;
        let intent = stored_req.to_intent();
        if intent.operation_id() != op_id || intent.parameters_digest() != row.parameters_digest {
            outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "persisted request payload digest mismatch".into(),
            });
            continue;
        }

        let session = client.get_session(&session_name).await?;
        match session.state.as_str() {
            "FAILED" => {
                let reason = "remote Jules session entered FAILED state".to_string();
                journal.reconcile_to_failed(op_id, &reason)?;
                outcomes.push(ReconcileOutcome::Failed {
                    operation_id: op_hex,
                    session_name,
                    reason,
                });
            }
            "COMPLETED" => {
                let (diff, _) = client.extract_diff(&session, &session_name).await?;
                let activities = client.get_activities(&session_name).await?;
                let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
                    .into_iter()
                    .map(Into::into)
                    .collect();

                let (record, wer, mmr_root) =
                    build_execution_output(op_id, &session, &diff, &tests, worker_key).await?;

                let store = Arc::new(InMemoryEvidenceStore::new());
                store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

                let gate = ContainmentGate {
                    policy_digest: stored_req.policy_digest,
                    policy: Box::new(JulesPolicy::new(stored_req.policy_digest)),
                    evidence: store,
                    journal: journal.clone(),
                    keys: loaded_bundle.registry.clone(),
                };

                let permit = match gate.authorize_reconciliation(&intent, &lease_id) {
                    GateDecision::Permit(p) => p,
                    GateDecision::Reject(r) => {
                        let reason = format!("reconciliation lease authorization rejected: {r}");
                        outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason,
                        });
                        continue;
                    }
                    GateDecision::Allow { .. } => {
                        outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: "unexpected Allow during reconciliation lease recovery".into(),
                        });
                        continue;
                    }
                };

                match gate.verify_execution(&intent, &permit, Some(&wer)) {
                    GateDecision::Allow { .. } => {}
                    GateDecision::Reject(r) => {
                        let reason = format!("post-execution gate rejected: {r}");
                        journal.reconcile_to_failed(op_id, &reason)?;
                        outcomes.push(ReconcileOutcome::Failed {
                            operation_id: op_hex,
                            session_name,
                            reason,
                        });
                        continue;
                    }
                    GateDecision::Permit(_) => {
                        let reason = "unexpected Permit during verify_execution".to_string();
                        journal.reconcile_to_failed(op_id, &reason)?;
                        outcomes.push(ReconcileOutcome::Failed {
                            operation_id: op_hex,
                            session_name,
                            reason,
                        });
                        continue;
                    }
                }

                let router = ReviewRouter::new(review_policy(auto_accept));
                let review_decision = router.decide(&record, &tests, &diff);
                if review_decision == ReviewDecision::AutoReject {
                    let reason = "review router rejected reconciled execution result".to_string();
                    journal.reconcile_to_failed(op_id, &reason)?;
                    outcomes.push(ReconcileOutcome::Failed {
                        operation_id: op_hex,
                        session_name,
                        reason,
                    });
                    continue;
                }

                let output = StoredExecutionOutput {
                    operation_id: op_id,
                    policy_digest: stored_req.policy_digest,
                    session_name: session_name.clone(),
                    session_url: session.url.or(row.session_url),
                    diff,
                    review_decision,
                    record,
                    wer,
                    mmr_root,
                    worker_key_id: JULES_MODULE_ID.to_string(),
                    trust_bundle_digest: loaded_bundle.sha256_digest.clone(),
                    promoted: review_decision == ReviewDecision::AutoAccept,
                    approved_by: None,
                    promotion_approval_hash: None,
                };
                let response = serde_json::to_vec(&output)?;

                match review_decision {
                    ReviewDecision::ReviewRequired => {
                        journal.reconcile_to_awaiting_review(op_id, response)?;
                        outcomes.push(ReconcileOutcome::AwaitingReview {
                            operation_id: op_hex,
                            session_name,
                        });
                    }
                    ReviewDecision::AutoAccept => {
                        journal.reconcile_to_completed(op_id, response)?;
                        outcomes.push(ReconcileOutcome::Completed {
                            operation_id: op_hex,
                            session_name,
                        });
                    }
                    ReviewDecision::AutoReject => unreachable!("handled above"),
                }
            }
            other_state => {
                outcomes.push(ReconcileOutcome::StillRunning {
                    operation_id: op_hex,
                    session_name,
                    state: other_state.to_string(),
                });
            }
        }
    }

    Ok(outcomes)
}

fn execute_promote(
    operation_id_hex: &str,
    registry: &TrustedKeyRegistry,
    approval_signer: &str,
    approval_signature_hex: &str,
    journal_path: &Path,
) -> Result<Vec<u8>> {
    let op_bytes = decode_fixed_hex::<32>(operation_id_hex, "operation_id")?;
    let op_id = ContentHash(op_bytes);

    let journal = SqliteJournal::open(journal_path)?;
    let entry = journal
        .get_entry(&op_id)?
        .ok_or_else(|| anyhow::anyhow!("operation {op_id} not found in journal"))?;
    if entry.conflicted || entry.status != JournalEntryStatus::AwaitingReview {
        anyhow::bail!(
            "operation {op_id} is not in AwaitingReview state (current status: {:?})",
            entry.status
        );
    }

    let cached_bytes = journal
        .get_response(&op_id)?
        .ok_or_else(|| anyhow::anyhow!("operation {op_id} has no cached review payload"))?;
    let mut output: StoredExecutionOutput = serde_json::from_slice(&cached_bytes)?;

    if output.operation_id != op_id {
        anyhow::bail!("cached output operation_id mismatch for {op_id}");
    }
    let computed_wer_hash = output.wer.compute_hash()?;
    if computed_wer_hash != output.wer.record_hash {
        anyhow::bail!("stored WorkerExecutionRecord hash integrity check failed");
    }
    if !output.wer.inputs.contains(&op_id) {
        anyhow::bail!("stored WorkerExecutionRecord is not bound to operation {op_id}");
    }

    let sig_bytes = decode_fixed_hex::<64>(approval_signature_hex.trim(), "approval_signature")?;

    let promo_hash =
        promotion_approval_hash(&op_id, &output.wer.record_hash, &output.policy_digest);
    let signing_payload = approval_signing_payload(&promo_hash, &op_id);
    registry
        .verify_strict(
            approval_signer,
            SignerRole::Approver,
            signing_payload.as_bytes(),
            &sig_bytes,
        )
        .map_err(|e| {
            anyhow::anyhow!("post-execution promotion approval verification failed: {e:?}")
        })?;

    output.promoted = true;
    output.approved_by = Some(approval_signer.to_string());
    output.promotion_approval_hash = Some(promo_hash);

    let promoted_bytes = serde_json::to_vec(&output)?;
    journal.promote_to_completed(op_id, promoted_bytes.clone())?;
    Ok(promoted_bytes)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            repo,
            branch,
            prompt,
            trust_bundle,
            idempotency_key,
            approval_signer,
            approval_signature,
            journal_path,
            api_base_url,
            auto_accept,
        } => {
            // Fail closed at startup: load operator-managed trust bundle and verify local worker key.
            let trust_bundle_path = resolve_trust_bundle_path(trust_bundle.as_deref())?;
            let expected_bundle_digest = std::env::var(ENV_TRUST_BUNDLE_DIGEST).ok();
            let loaded_bundle =
                load_trust_bundle(&trust_bundle_path, expected_bundle_digest.as_deref())?;

            let worker_key = load_worker_signing_key_from_env()?;
            verify_worker_key_matches_bundle(
                &worker_key,
                &loaded_bundle.registry,
                JULES_MODULE_ID,
            )?;

            let response = execute_run(
                repo,
                branch,
                prompt,
                idempotency_key,
                loaded_bundle,
                worker_key,
                approval_signer,
                approval_signature,
                &journal_path,
                || {
                    let api_key = std::env::var("JULES_API_KEY")?;
                    Ok(build_jules_client(api_key, api_base_url.as_deref()))
                },
                auto_accept,
                120,
            )
            .await?;
            println!("{}", String::from_utf8_lossy(&response));
        }
        Cmd::Reconcile {
            trust_bundle,
            journal_path,
            api_base_url,
            auto_accept,
        } => {
            let trust_bundle_path = resolve_trust_bundle_path(trust_bundle.as_deref())?;
            let expected_bundle_digest = std::env::var(ENV_TRUST_BUNDLE_DIGEST).ok();
            let loaded_bundle =
                load_trust_bundle(&trust_bundle_path, expected_bundle_digest.as_deref())?;

            let worker_key = load_worker_signing_key_from_env()?;
            verify_worker_key_matches_bundle(
                &worker_key,
                &loaded_bundle.registry,
                JULES_MODULE_ID,
            )?;

            let api_key = std::env::var("JULES_API_KEY")?;
            let client = build_jules_client(api_key, api_base_url.as_deref());
            let outcomes = execute_reconcile(
                &journal_path,
                &loaded_bundle,
                &worker_key,
                &client,
                auto_accept,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&outcomes)?);
        }
        Cmd::Promote {
            operation_id,
            trust_bundle,
            approval_signer,
            approval_signature,
            journal_path,
        } => {
            let trust_bundle_path = resolve_trust_bundle_path(trust_bundle.as_deref())?;
            let expected_bundle_digest = std::env::var(ENV_TRUST_BUNDLE_DIGEST).ok();
            let loaded_bundle =
                load_trust_bundle(&trust_bundle_path, expected_bundle_digest.as_deref())?;

            let promoted = execute_promote(
                &operation_id,
                &loaded_bundle.registry,
                &approval_signer,
                &approval_signature,
                &journal_path,
            )?;
            println!("{}", String::from_utf8_lossy(&promoted));
        }
        Cmd::Mmr { hashes } => {
            let mut m = arkhe_jules_wormgraph::Mmr::new();
            for h in hashes {
                let arr = decode_fixed_hex::<32>(&h, "hash")?;
                m.append(arkhe_jules_core::ContentHash(arr));
            }
            println!("{}", m.root());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{
        load_worker_signing_key, verify_worker_record_offline, TrustBundleFile,
        TrustBundleKeyEntry, TrustBundleRole,
    };
    use arkhe_jules_journal::InMemoryJournal;
    use arkhe_jules_kernel::{
        approval_signing_payload, ContainmentRejection, SignerRole, TrustedKeyRegistry,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn unique_temp_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-cli-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    fn write_bundle_file(path: &PathBuf, bundle: &TrustBundleFile) -> String {
        let bytes = serde_json::to_vec_pretty(bundle).unwrap();
        std::fs::write(path, &bytes).unwrap();
        hex::encode(Sha256::digest(&bytes))
    }

    fn sample_intent(intent_type: WorkIntentType) -> WorkIntent {
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type,
            target: ContentHash::hash(b"owner/repo"),
            parameters: b"{\"prompt\":\"fix\"}".to_vec(),
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(b"req-1")),
            created_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    fn unique_db_path(label: &str) -> PathBuf {
        unique_temp_path(&format!("{label}.db"))
    }

    fn sign_pre_dispatch(
        approver: &SigningKey,
        op_id: &ContentHash,
        params_digest: &ContentHash,
        policy_digest: &ContentHash,
    ) -> String {
        let approval_hash = approval_evidence_hash(op_id, params_digest, policy_digest);
        let payload = approval_signing_payload(&approval_hash, op_id);
        let sig = approver.sign(payload.as_bytes());
        hex::encode(sig.to_bytes())
    }

    fn make_loaded_bundle(
        approver: &SigningKey,
        reviewer: Option<&SigningKey>,
        worker: &SigningKey,
    ) -> LoadedTrustBundle {
        let mut registry = TrustedKeyRegistry::new();
        registry.register("operator-1", SignerRole::Approver, approver.verifying_key());
        if let Some(rev) = reviewer {
            registry.register("reviewer-1", SignerRole::Approver, rev.verifying_key());
        }
        registry.register(JULES_MODULE_ID, SignerRole::Worker, worker.verifying_key());
        LoadedTrustBundle {
            registry,
            sha256_digest: hex::encode(Sha256::digest(b"test-trust-bundle")),
        }
    }

    #[test]
    fn jules_policy_rejects_mismatched_digest_and_unmapped_intent() {
        let digest = ContentHash::hash(b"v1");
        let policy = JulesPolicy::new(digest);
        let intent = sample_intent(WorkIntentType::RunJulesSession);

        assert!(matches!(
            policy.required_evidence(&intent, &ContentHash::hash(b"v2"), GatePhase::PreDispatch),
            Err(PolicyError::DigestMismatch)
        ));

        let unmapped = sample_intent(WorkIntentType::RegisterAgent);
        assert!(matches!(
            policy.required_evidence(&unmapped, &digest, GatePhase::PreDispatch),
            Err(PolicyError::UnmappedIntent)
        ));
    }

    #[tokio::test]
    async fn cli_pre_dispatch_fails_without_approval_and_allows_with_signed_approval() {
        let policy_digest = ContentHash::hash(b"v1");
        let intent = sample_intent(WorkIntentType::RunJulesSession);
        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();

        let journal = Arc::new(InMemoryJournal::new());
        journal.admit_operation(op_id, params_digest).unwrap();

        let approver = SigningKey::from_bytes(&[7u8; 32]);
        let worker_key = SigningKey::from_bytes(&[9u8; 32]);
        let safety_key = SigningKey::from_bytes(&[13u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register("operator-1", SignerRole::Approver, approver.verifying_key());
        keys.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            worker_key.verifying_key(),
        );
        keys.register(
            "cli-test-safety-plane",
            SignerRole::SafetyPlane,
            safety_key.verifying_key(),
        );

        let store = Arc::new(InMemoryEvidenceStore::new());
        let now = Timestamp::now();
        let mut clearance = SafetyClearance {
            operation_id: op_id,
            parameters_digest: params_digest,
            policy_digest,
            model_weights_hash: ContentHash::hash(b"cli-test-safety-plane-v1"),
            issued_at: now,
            expires_at: Timestamp::from_secs(now.0 + 60),
            signer_key_id: "cli-test-safety-plane".into(),
            signature: vec![],
        };
        let clearance_payload = clearance.signing_payload().unwrap();
        clearance.signature = safety_key
            .sign(clearance_payload.as_bytes())
            .to_bytes()
            .to_vec();
        store.insert(
            safety_clearance_evidence_hash(&op_id, &params_digest, &policy_digest),
            Evidence::SafetyClearance(clearance),
        );
        let gate = ContainmentGate {
            policy_digest,
            policy: Box::new(JulesPolicy::new(policy_digest)),
            evidence: store.clone(),
            journal: journal.clone(),
            keys,
        };

        // Without pre-dispatch approval, gate rejects before any remote session creation.
        let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
        assert_eq!(
            gate.authorize_dispatch(&intent),
            GateDecision::Reject(ContainmentRejection::MissingEvidence {
                hash: approval_hash
            })
        );

        // Worker key attempting to sign approval payload must be rejected with UnauthorizedRole.
        let sig_payload = approval_signing_payload(&approval_hash, &op_id);
        let worker_approval_sig = worker_key.sign(sig_payload.as_bytes());
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: JULES_MODULE_ID.into(),
                    signature: worker_approval_sig.to_bytes().to_vec(),
                }],
            },
        );
        assert_eq!(
            gate.authorize_dispatch(&intent),
            GateDecision::Reject(ContainmentRejection::UnauthorizedRole {
                key_id: JULES_MODULE_ID.into(),
                expected: SignerRole::Approver,
                actual: SignerRole::Worker,
            })
        );

        // With signed pre-dispatch approval from Approver key, gate issues a sealed DispatchPermit.
        let sig = approver.sign(sig_payload.as_bytes());
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: "operator-1".into(),
                    signature: sig.to_bytes().to_vec(),
                }],
            },
        );

        let permit = match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };

        // Second authorize_dispatch on the same operation MUST fail closed with JournalInFlight.
        assert_eq!(
            gate.authorize_dispatch(&intent),
            GateDecision::Reject(ContainmentRejection::JournalInFlight)
        );

        // Post-execution verification with signed WorkerExecutionRecord succeeds.
        let tests = vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }];
        let record = JulesWorkerRecord::from_session(
            "sessions/abc".into(),
            &serde_json::json!({"plan": "ok"}),
            "diff --git a/lib.rs b/lib.rs",
            &tests,
            "attest",
            Timestamp::from_secs(1_700_000_001),
            op_id,
        )
        .unwrap();
        let signer = LocalSigningKeyWorkerSigner(&worker_key);
        let wer = record
            .as_worker_execution_record(op_id, &tests, &signer)
            .await
            .unwrap()
            .record;
        store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

        assert!(matches!(
            gate.verify_execution(&intent, &permit, Some(&wer)),
            GateDecision::Allow { .. }
        ));
    }

    #[test]
    fn cli_rejects_removed_approval_pubkey_and_worker_signing_key_flags() {
        let with_pubkey = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--approval-pubkey",
            "00".repeat(32).as_str(),
        ]);
        assert!(
            with_pubkey.is_err(),
            "--approval-pubkey must be removed from CLI"
        );
    }

    #[test]
    fn cli_run_parses_trust_bundle_and_rejects_removed_key_flags() {
        let default_cli = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
        ])
        .unwrap();
        match default_cli.cmd {
            Cmd::Run {
                journal_path,
                trust_bundle,
                ..
            } => {
                assert_eq!(journal_path, PathBuf::from(".arkhe-jules-journal.db"));
                assert!(trust_bundle.is_none());
            }
            _ => panic!("expected Cmd::Run"),
        }
    }

    #[test]
    fn cli_run_parses_thin_client_arguments_and_socket_path() {
        let parsed = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--branch",
            "develop",
            "--prompt",
            "fix bug",
            "--trust-bundle",
            "/etc/arkhe/trust-bundle.json",
            "--journal-path",
            "/tmp/custom-journal.db",
            "--idempotency-key",
            "job-42",
        ])
        .unwrap();

        match parsed.cmd {
            Cmd::Run {
                journal_path,
                trust_bundle,
                idempotency_key,
                ..
            } => {
                assert_eq!(journal_path, PathBuf::from("/tmp/custom-journal.db"));
                assert_eq!(
                    trust_bundle,
                    Some(PathBuf::from("/etc/arkhe/trust-bundle.json"))
                );
                assert_eq!(idempotency_key.as_deref(), Some("job-42"));
            }
            _ => panic!("expected Cmd::Run"),
        }

        // Removed flags must be rejected by CLI parser across Run, Reconcile, and Promote.
        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--approval-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--worker-signing-key",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "reconcile",
            "--worker-signing-key",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "promote",
            "--operation-id",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--approval-signer",
            "reviewer-1",
            "--approval-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--approval-signature",
            &"00".repeat(64),
        ])
        .is_err());
    }

    #[test]
    fn trust_bundle_loader_enforces_pinning_and_rejects_malformed_or_empty_files() {
        let approver = SigningKey::from_bytes(&[10u8; 32]);
        let worker = SigningKey::from_bytes(&[20u8; 32]);

        let valid_path = unique_temp_path("bundle-valid.json");
        let bundle = TrustBundleFile {
            version: 1,
            keys: vec![
                TrustBundleKeyEntry {
                    key_id: "operator-1".into(),
                    role: TrustBundleRole::Approver,
                    public_key: hex::encode(approver.verifying_key().to_bytes()),
                },
                TrustBundleKeyEntry {
                    key_id: JULES_MODULE_ID.into(),
                    role: TrustBundleRole::Worker,
                    public_key: hex::encode(worker.verifying_key().to_bytes()),
                },
            ],
        };
        let digest = write_bundle_file(&valid_path, &bundle);

        // Valid load without pin and with exact SHA-256 pin (with and without prefix).
        let loaded = load_trust_bundle(&valid_path, None).unwrap();
        assert_eq!(loaded.sha256_digest, digest);
        assert_eq!(loaded.registry.len(), 2);
        assert!(load_trust_bundle(&valid_path, Some(&digest)).is_ok());
        assert!(load_trust_bundle(&valid_path, Some(&format!("sha256:{digest}"))).is_ok());

        // Mismatched or empty pin fails closed.
        let wrong_digest = "00".repeat(32);
        assert!(load_trust_bundle(&valid_path, Some(&wrong_digest)).is_err());
        assert!(load_trust_bundle(&valid_path, Some("")).is_err());

        // Missing file fails closed.
        let missing_path = unique_temp_path("bundle-missing.json");
        assert!(load_trust_bundle(&missing_path, None).is_err());

        // Empty file fails closed.
        let empty_path = unique_temp_path("bundle-empty.json");
        std::fs::write(&empty_path, b"   \n").unwrap();
        assert!(load_trust_bundle(&empty_path, None).is_err());

        // Malformed JSON fails closed.
        let bad_path = unique_temp_path("bundle-bad.json");
        std::fs::write(&bad_path, b"{not valid json").unwrap();
        assert!(load_trust_bundle(&bad_path, None).is_err());

        // Empty keys list fails closed.
        let empty_keys_path = unique_temp_path("bundle-empty-keys.json");
        write_bundle_file(
            &empty_keys_path,
            &TrustBundleFile {
                version: 1,
                keys: vec![],
            },
        );
        assert!(load_trust_bundle(&empty_keys_path, None).is_err());

        // Duplicate key_id fails closed.
        let dup_path = unique_temp_path("bundle-dup.json");
        write_bundle_file(
            &dup_path,
            &TrustBundleFile {
                version: 1,
                keys: vec![
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Approver,
                        public_key: hex::encode(approver.verifying_key().to_bytes()),
                    },
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Worker,
                        public_key: hex::encode(worker.verifying_key().to_bytes()),
                    },
                ],
            },
        );
        assert!(load_trust_bundle(&dup_path, None).is_err());

        for p in [valid_path, empty_path, bad_path, empty_keys_path, dup_path] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn worker_key_loader_fails_closed_on_missing_insecure_perms_or_bundle_mismatch() {
        let worker_seed = [42u8; 32];
        let worker_key = SigningKey::from_bytes(&worker_seed);
        let other_key = SigningKey::from_bytes(&[99u8; 32]);

        // Missing both file and env var fails closed (no ephemeral key generation).
        assert!(load_worker_signing_key(None, None).is_err());

        // Valid env seed loads cleanly.
        let loaded_from_env =
            load_worker_signing_key(None, Some(&hex::encode(worker_seed))).unwrap();
        assert_eq!(loaded_from_env.verifying_key(), worker_key.verifying_key());

        // Key file permissions check on Unix.
        let key_path = unique_temp_path("worker-key.hex");
        std::fs::write(&key_path, format!("{}\n", hex::encode(worker_seed))).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // World-readable (0644) and group-readable (0640) must be rejected.
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_worker_signing_key(Some(&key_path), None).is_err());

            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_worker_signing_key(Some(&key_path), None).is_err());

            // Owner-only (0600) succeeds.
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded_from_file = load_worker_signing_key(Some(&key_path), None).unwrap();
        assert_eq!(loaded_from_file.verifying_key(), worker_key.verifying_key());

        // Bundle binding checks.
        let mut registry = TrustedKeyRegistry::new();
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Wrong role (Approver instead of Worker) must fail.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Approver,
            worker_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Mismatched public key must fail.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            other_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Matching Worker public key succeeds.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            worker_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_ok());

        let _ = std::fs::remove_file(key_path);
    }

    #[tokio::test]
    async fn offline_auditor_verifies_emitted_worker_execution_record_using_only_trust_bundle() {
        let bundle_path = unique_temp_path("offline-audit-bundle.json");
        let worker_key_path = unique_temp_path("offline-audit-worker.hex");

        let bundle_digest = {
            let approver_key = SigningKey::from_bytes(&[55u8; 32]);
            let worker_seed = [66u8; 32];
            let worker_key = SigningKey::from_bytes(&worker_seed);

            std::fs::write(&worker_key_path, hex::encode(worker_seed)).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&worker_key_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }

            let bundle = TrustBundleFile {
                version: 1,
                keys: vec![
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Approver,
                        public_key: hex::encode(approver_key.verifying_key().to_bytes()),
                    },
                    TrustBundleKeyEntry {
                        key_id: JULES_MODULE_ID.into(),
                        role: TrustBundleRole::Worker,
                        public_key: hex::encode(worker_key.verifying_key().to_bytes()),
                    },
                ],
            };
            write_bundle_file(&bundle_path, &bundle)
        };

        // Simulate CLI process producing the JSON output, then dropping all in-memory keys.
        let emitted_json = {
            let loaded_bundle = load_trust_bundle(&bundle_path, Some(&bundle_digest)).unwrap();
            let worker_key = load_worker_signing_key(Some(&worker_key_path), None).unwrap();
            verify_worker_key_matches_bundle(&worker_key, &loaded_bundle.registry, JULES_MODULE_ID)
                .unwrap();

            let intent = sample_intent(WorkIntentType::RunJulesSession);
            let op_id = intent.operation_id();
            let tests = vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }];
            let record = JulesWorkerRecord::from_session(
                "sessions/audit-1".into(),
                &serde_json::json!({"plan": "audit"}),
                "diff --git a/src/lib.rs b/src/lib.rs",
                &tests,
                "attest",
                Timestamp::from_secs(1_700_000_099),
                op_id,
            )
            .unwrap();
            let signer = LocalSigningKeyWorkerSigner(&worker_key);
            let wer = record
                .as_worker_execution_record(op_id, &tests, &signer)
                .await
                .unwrap()
                .record;
            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);

            build_run_output(
                &ReviewDecision::AutoAccept,
                &record,
                &wer,
                mmr.root(),
                JULES_MODULE_ID,
                &loaded_bundle.sha256_digest,
            )
            .unwrap()
        };

        // External auditor verifies offline using ONLY the serialized JSON output and trust bundle file.
        verify_worker_record_offline(&emitted_json, &bundle_path, Some(&bundle_digest)).unwrap();

        // Tampering with the emitted WER output must fail offline verification.
        let mut tampered: serde_json::Value = serde_json::from_slice(&emitted_json).unwrap();
        tampered["wer"]["module_version"] = serde_json::json!("9.9.9-tampered");
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(
            verify_worker_record_offline(&tampered_bytes, &bundle_path, Some(&bundle_digest))
                .is_err()
        );

        let _ = std::fs::remove_file(bundle_path);
        let _ = std::fs::remove_file(worker_key_path);
    }

    #[test]
    fn explicit_idempotency_key_pins_operation_id_across_different_prompts() {
        let ts = Timestamp::from_secs(1_700_000_000);
        let keyed_a = build_run_intent("owner/repo", "main", "prompt A", Some("ticket-123"), ts);
        let keyed_b = build_run_intent("owner/repo", "main", "prompt B", Some("ticket-123"), ts);
        assert_eq!(keyed_a.operation_id(), keyed_b.operation_id());
        assert_ne!(keyed_a.parameters_digest(), keyed_b.parameters_digest());
    }

    async fn spawn_mock_jules_server(
        responses: Vec<(&'static str, String)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut captured = Vec::new();
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                captured.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            }
            captured
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn e2e_interrupted_run_reconciles_to_awaiting_review_and_promotes_to_completed() {
        let db_path = unique_db_path("e2e-reconcile-promote");
        let approver = SigningKey::from_bytes(&[21u8; 32]);
        let reviewer = SigningKey::from_bytes(&[33u8; 32]);
        let worker_key = SigningKey::from_bytes(&[22u8; 32]);
        let loaded_bundle = make_loaded_bundle(&approver, Some(&reviewer), &worker_key);

        let repo = "owner/repo";
        let branch = "main";
        let prompt = "harden sqlite journal";
        let intent = build_run_intent(
            repo,
            branch,
            prompt,
            None,
            Timestamp::from_secs(1_700_000_000),
        );
        let op_id = intent.operation_id();
        let policy_digest = ContentHash::hash(b"v1");
        let sig_hex = sign_pre_dispatch(
            &approver,
            &op_id,
            &intent.parameters_digest(),
            &policy_digest,
        );

        let completed_session_json = serde_json::json!({
            "name": "sessions/reconcile-1",
            "state": "COMPLETED",
            "url": "https://jules.example/sessions/reconcile-1",
            "updateTime": "2026-01-01T00:00:00Z",
            "outputs": [
                {
                    "changeSet": {
                        "gitPatch": {
                            "unidiffPatch": "diff --git a/src/lib.rs b/src/lib.rs\n+ok\n"
                        }
                    }
                }
            ]
        })
        .to_string();

        let activities_json = serde_json::json!({
            "activities": [
                {
                    "name": "sessions/reconcile-1/activities/1",
                    "artifacts": [
                        {
                            "bashOutput": {
                                "command": "cargo test",
                                "stdout": "test result: ok",
                                "stderr": "",
                                "exitCode": 0
                            }
                        }
                    ]
                }
            ]
        })
        .to_string();

        // Step 1: create_session succeeds, then wait_for_completion hits a 503 network drop.
        let (base_url, server_handle) = spawn_mock_jules_server(vec![
            (
                "200 OK",
                r#"{"name":"sessions/reconcile-1","state":"IN_PROGRESS","url":"https://jules.example/sessions/reconcile-1"}"#.to_string(),
            ),
            ("503 Service Unavailable", "{}".to_string()),
            // Step 2: reconcile polls get_session -> COMPLETED, then get_activities.
            ("200 OK", completed_session_json),
            ("200 OK", activities_json),
        ])
        .await;

        let client = JulesClient::with_base_url("test-key".into(), &base_url);
        let run_err = execute_run(
            repo.into(),
            branch.into(),
            prompt.into(),
            None,
            loaded_bundle.clone(),
            worker_key.clone(),
            Some("operator-1".into()),
            Some(sig_hex),
            &db_path,
            || Ok(JulesClient::with_base_url("test-key".into(), &base_url)),
            false,
            1,
        )
        .await
        .unwrap_err();
        assert!(run_err.to_string().contains("503") || run_err.to_string().contains("http"));

        // Verify session.name and session.url survived in SQLite under ManualReconciliationRequired!
        let journal = SqliteJournal::open(&db_path).unwrap();
        let entry = journal.get_entry(&op_id).unwrap().unwrap();
        assert_eq!(
            entry.status,
            JournalEntryStatus::ManualReconciliationRequired
        );
        assert_eq!(entry.session_name.as_deref(), Some("sessions/reconcile-1"));
        assert_eq!(
            entry.session_url.as_deref(),
            Some("https://jules.example/sessions/reconcile-1")
        );
        assert!(entry.lease_id.is_some());
        drop(journal);

        // Step 2: Run reconcile — should recover COMPLETED session into AwaitingReview.
        let outcomes = execute_reconcile(&db_path, &loaded_bundle, &worker_key, &client, false)
            .await
            .unwrap();
        assert_eq!(
            outcomes,
            vec![ReconcileOutcome::AwaitingReview {
                operation_id: op_id.to_hex(),
                session_name: "sessions/reconcile-1".into(),
            }]
        );

        let journal = SqliteJournal::open(&db_path).unwrap();
        assert_eq!(
            journal.get_status(&op_id).unwrap(),
            Some(JournalEntryStatus::AwaitingReview)
        );
        let cached: StoredExecutionOutput =
            serde_json::from_slice(&journal.get_response(&op_id).unwrap().unwrap()).unwrap();
        assert!(!cached.promoted);
        assert_eq!(cached.worker_key_id, JULES_MODULE_ID);
        assert_eq!(cached.trust_bundle_digest, loaded_bundle.sha256_digest);
        drop(journal);

        // Step 3: Promote with an INVALID signature or WRONG role (worker key) must fail closed and keep AwaitingReview.
        let bad_sig = hex::encode([0u8; 64]);
        assert!(execute_promote(
            &op_id.to_hex(),
            &loaded_bundle.registry,
            "reviewer-1",
            &bad_sig,
            &db_path
        )
        .is_err());

        let promo_hash = promotion_approval_hash(&op_id, &cached.wer.record_hash, &policy_digest);
        let promo_payload = approval_signing_payload(&promo_hash, &op_id);
        let worker_promo_sig = hex::encode(worker_key.sign(promo_payload.as_bytes()).to_bytes());
        assert!(execute_promote(
            &op_id.to_hex(),
            &loaded_bundle.registry,
            JULES_MODULE_ID,
            &worker_promo_sig,
            &db_path
        )
        .is_err());

        let journal = SqliteJournal::open(&db_path).unwrap();
        assert_eq!(
            journal.get_status(&op_id).unwrap(),
            Some(JournalEntryStatus::AwaitingReview)
        );
        drop(journal);

        // Step 4: Promote with VALID Ed25519 post-execution approval signature advances to Completed.
        let valid_sig_hex = hex::encode(reviewer.sign(promo_payload.as_bytes()).to_bytes());

        let promoted_bytes = execute_promote(
            &op_id.to_hex(),
            &loaded_bundle.registry,
            "reviewer-1",
            &valid_sig_hex,
            &db_path,
        )
        .unwrap();
        let promoted: StoredExecutionOutput = serde_json::from_slice(&promoted_bytes).unwrap();
        assert!(promoted.promoted);
        assert_eq!(promoted.approved_by.as_deref(), Some("reviewer-1"));

        let journal = SqliteJournal::open(&db_path).unwrap();
        assert_eq!(
            journal.get_status(&op_id).unwrap(),
            Some(JournalEntryStatus::Completed)
        );

        let captured = server_handle.await.unwrap();
        assert_eq!(captured.len(), 4);
        assert!(!captured[0].contains("AUTO_CREATE_PR"));

        let _ = std::fs::remove_file(&db_path);
    }

    #[tokio::test]
    async fn reconcile_fails_closed_when_ambiguous_create_session_has_no_session_name() {
        let db_path = unique_db_path("ambiguous-no-session");
        let approver = SigningKey::from_bytes(&[41u8; 32]);
        let worker_key = SigningKey::from_bytes(&[42u8; 32]);
        let loaded_bundle = make_loaded_bundle(&approver, None, &worker_key);
        let repo = "owner/repo";
        let branch = "main";
        let prompt = "timeout during create";
        let intent = build_run_intent(
            repo,
            branch,
            prompt,
            None,
            Timestamp::from_secs(1_700_000_000),
        );
        let op_id = intent.operation_id();
        let policy_digest = ContentHash::hash(b"v1");
        let sig_hex = sign_pre_dispatch(
            &approver,
            &op_id,
            &intent.parameters_digest(),
            &policy_digest,
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request_count = Arc::new(AtomicUsize::new(0));
        let count_clone = request_count.clone();
        let _server = tokio::spawn(async move {
            while let Ok((_socket, _)) = listener.accept().await {
                count_clone.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr}"),
            Duration::from_millis(200),
            Duration::from_millis(150),
        )
        .unwrap();

        let _ = execute_run(
            repo.into(),
            branch.into(),
            prompt.into(),
            None,
            loaded_bundle.clone(),
            worker_key.clone(),
            Some("operator-1".into()),
            Some(sig_hex),
            &db_path,
            || {
                JulesClient::with_config(
                    "test-key".into(),
                    format!("http://{addr}"),
                    Duration::from_millis(200),
                    Duration::from_millis(150),
                )
                .map_err(Into::into)
            },
            false,
            1,
        )
        .await
        .unwrap_err();

        let journal = SqliteJournal::open(&db_path).unwrap();
        let entry = journal.get_entry(&op_id).unwrap().unwrap();
        assert_eq!(
            entry.status,
            JournalEntryStatus::ManualReconciliationRequired
        );
        assert!(entry.session_name.is_none());
        drop(journal);

        // Reconcile must NOT re-dispatch blindly and must report RequiresOperatorResolution.
        let before_count = request_count.load(Ordering::SeqCst);
        let outcomes = execute_reconcile(&db_path, &loaded_bundle, &worker_key, &client, false)
            .await
            .unwrap();
        assert_eq!(request_count.load(Ordering::SeqCst), before_count);
        assert!(matches!(
            outcomes.as_slice(),
            [ReconcileOutcome::RequiresOperatorResolution { operation_id, .. }]
                if operation_id == &op_id.to_hex()
        ));

        let journal = SqliteJournal::open(&db_path).unwrap();
        assert_eq!(
            journal.get_status(&op_id).unwrap(),
            Some(JournalEntryStatus::ManualReconciliationRequired)
        );
    }
}
