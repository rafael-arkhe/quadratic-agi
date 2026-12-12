use anyhow::Result;
use arkhe_jules_client::{error::JulesError, session::Session, JulesClient};
use arkhe_jules_core::{
    CognitiveOperation, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType,
    WorkerExecutionRecord,
};
use arkhe_jules_journal::{AdmissionResult, FileJournal, ReconciliationMetadata};
use arkhe_jules_kernel::{
    Binding, ContainmentGate, DispatchPermit, Evidence, EvidenceKindRequirement, GateDecision,
    GatePhase, InMemoryEvidenceStore, PolicyError, PolicyEvaluator, RequiredEvidence,
    SignerAttestation, TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord, JULES_MODULE_ID};
use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "arkhe-jules",
    version,
    about = "Arkhe kernel applied to Jules sessions"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Executa uma sessão Jules e produz um JulesWorkerRecord (completo end-to-end).
    Run {
        #[arg(long)]
        repo: String,
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(long)]
        prompt: String,
        /// Trusted approval signer identifier for pre-dispatch authorization.
        #[arg(long)]
        approval_signer: Option<String>,
        /// Hex-encoded 32-byte Ed25519 verifying key for the approval signer.
        #[arg(long)]
        approval_pubkey: Option<String>,
        /// Hex-encoded 64-byte Ed25519 signature over the canonical approval payload.
        #[arg(long)]
        approval_signature: Option<String>,
        /// Optional hex-encoded 32-byte Ed25519 signing seed for the local worker key.
        #[arg(long)]
        worker_signing_key: Option<String>,
        /// Optional explicit idempotency key for request identity derivation.
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Path to the durable local operation journal file.
        #[arg(long, default_value = ".arkhe-jules-journal.json")]
        journal_path: PathBuf,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')]
        hashes: Vec<String>,
    },
}

/// Deterministic approval evidence hash derived solely from the intent and policy digest.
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

fn decode_fixed_hex<const N: usize>(input: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(input)?;
    if bytes.len() != N {
        anyhow::bail!("{label} must be {N} bytes (got {})", bytes.len());
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn load_or_generate_worker_key(hex_seed: Option<&str>) -> Result<SigningKey> {
    let env_seed = std::env::var("ARKHE_WORKER_SIGNING_KEY").ok();
    if let Some(seed_hex) = hex_seed.or(env_seed.as_deref()) {
        let seed = decode_fixed_hex::<32>(seed_hex, "worker_signing_key")?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let mut entropy = [0u8; 32];
    entropy[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    entropy[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let seed = ContentHash::hash(&entropy).0;
    Ok(SigningKey::from_bytes(&seed))
}

fn canonical_run_parameters(repo: &str, branch: &str, prompt: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "repo": repo,
        "branch": branch,
        "prompt": prompt,
    }))?)
}

fn canonical_parameters_digest(repo: &str, branch: &str, prompt: &str) -> Result<ContentHash> {
    let bytes = canonical_run_parameters(repo, branch, prompt)?;
    Ok(ContentHash::hash(&bytes))
}

fn build_run_intent(
    repo: &str,
    branch: &str,
    prompt: &str,
    idempotency_key: Option<&str>,
) -> Result<WorkIntent> {
    let parameters_bytes = canonical_run_parameters(repo, branch, prompt)?;
    let request_identity = match idempotency_key {
        Some(key) if !key.is_empty() => RequestIdentity(ContentHash::domain(
            "ARKHE/JULES/IDEMPOTENCY/v1",
            &[key.as_bytes()],
        )),
        _ => RequestIdentity(ContentHash::hash(&parameters_bytes)),
    };

    Ok(WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(repo.as_bytes()),
        parameters: parameters_bytes,
        context: vec![],
        request_identity,
        created_at: Timestamp::now(),
    })
}

#[derive(Debug)]
enum DispatchError {
    ParametersDigestMismatch {
        expected: ContentHash,
        computed: ContentHash,
    },
    Serialization(String),
    Client(JulesError),
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispatchError::ParametersDigestMismatch { expected, computed } => write!(
                f,
                "dispatch parameters digest mismatch: permit={expected}, computed={computed}"
            ),
            DispatchError::Serialization(msg) => {
                write!(f, "failed to serialize dispatch parameters: {msg}")
            }
            DispatchError::Client(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for DispatchError {}

impl DispatchError {
    fn is_ambiguous(&self) -> bool {
        match self {
            DispatchError::ParametersDigestMismatch { .. } | DispatchError::Serialization(_) => {
                false
            }
            DispatchError::Client(err) => err.is_ambiguous_dispatch_failure(),
        }
    }
}

/// Dispatch boundary requiring a sealed `DispatchPermit` whose `parameters_digest` matches
/// `(repo, branch, prompt)` before invoking `JulesClient::create_session`.
async fn dispatch_permitted_session(
    client: &JulesClient,
    permit: &DispatchPermit,
    prompt: &str,
    repo: &str,
    branch: &str,
) -> std::result::Result<Session, DispatchError> {
    let computed = canonical_parameters_digest(repo, branch, prompt)
        .map_err(|e| DispatchError::Serialization(e.to_string()))?;
    if computed != permit.parameters_digest() {
        return Err(DispatchError::ParametersDigestMismatch {
            expected: permit.parameters_digest(),
            computed,
        });
    }

    tracing::info!(
        operation_id = %permit.operation_id(),
        policy_digest = %permit.policy_digest(),
        "dispatching permitted Jules session"
    );
    client
        .create_session(prompt, repo, branch)
        .await
        .map_err(DispatchError::Client)
}

async fn dispatch_and_record_session(
    journal: &FileJournal,
    client: &JulesClient,
    permit: &DispatchPermit,
    prompt: &str,
    repo: &str,
    branch: &str,
) -> Result<Session> {
    let op_id = permit.operation_id();
    journal.mark_in_flight(op_id)?;

    match dispatch_permitted_session(client, permit, prompt, repo, branch).await {
        Ok(session) => {
            journal.record_session_metadata(op_id, session.name.clone(), session.url.clone())?;
            Ok(session)
        }
        Err(err) => {
            if err.is_ambiguous() {
                journal.mark_manual_reconciliation_with_metadata(
                    op_id,
                    ReconciliationMetadata {
                        session_name: None,
                        session_url: None,
                        failure_reason: Some(err.to_string()),
                    },
                )?;
            } else {
                journal.mark_failed_with_reason(op_id, err.to_string())?;
            }
            Err(err.into())
        }
    }
}

fn record_remote_execution_failure(
    journal: &FileJournal,
    op_id: ContentHash,
    session: &Session,
    err: &anyhow::Error,
) -> Result<()> {
    journal.mark_manual_reconciliation_with_metadata(
        op_id,
        ReconciliationMetadata {
            session_name: Some(session.name.clone()),
            session_url: session.url.clone(),
            failure_reason: Some(err.to_string()),
        },
    )?;
    Ok(())
}

fn commit_review_outcome(
    journal: &FileJournal,
    op_id: ContentHash,
    review_decision: ReviewDecision,
    session: &Session,
    diff: &str,
    record: &JulesWorkerRecord,
    wer: &WorkerExecutionRecord,
) -> Result<Vec<u8>> {
    match review_decision {
        ReviewDecision::AutoReject => {
            journal.mark_failed_with_reason(op_id, "review router rejected execution result")?;
            anyhow::bail!("review router rejected execution result");
        }
        ReviewDecision::ReviewRequired => {
            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);
            let response = serde_json::to_vec(&serde_json::json!({
                "review_decision": review_decision,
                "session_name": session.name,
                "session_url": session.url,
                "diff": diff,
                "record": record,
                "wer": wer,
                "mmr_root": mmr.root(),
            }))?;
            journal.mark_awaiting_review(op_id, response.clone())?;
            Ok(response)
        }
        ReviewDecision::AutoAccept => {
            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);
            let response = serde_json::to_vec(&serde_json::json!({
                "review_decision": review_decision,
                "session_name": session.name,
                "session_url": session.url,
                "record": record,
                "wer": wer,
                "mmr_root": mmr.root(),
            }))?;
            journal.mark_completed(op_id, response.clone())?;
            Ok(response)
        }
    }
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
            approval_signer,
            approval_pubkey,
            approval_signature,
            worker_signing_key,
            idempotency_key,
            journal_path,
        } => {
            let intent = build_run_intent(&repo, &branch, &prompt, idempotency_key.as_deref())?;

            let op_id = intent.operation_id();
            let params_digest = intent.parameters_digest();
            let policy_digest = ContentHash::hash(b"v1");

            let journal = Arc::new(FileJournal::open(&journal_path)?);
            match journal.admit_operation(op_id, params_digest)? {
                AdmissionResult::New => {}
                AdmissionResult::AlreadyCompleted { response, .. } => {
                    println!("{}", String::from_utf8_lossy(&response));
                    return Ok(());
                }
                AdmissionResult::AwaitingReview { response, .. } => {
                    anyhow::bail!(
                        "operation {op_id} is awaiting human review ({} bytes persisted)",
                        response.len()
                    );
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

            let worker_key = load_or_generate_worker_key(worker_signing_key.as_deref())?;
            let mut keys = TrustedKeyRegistry::new();
            keys.register(JULES_MODULE_ID, worker_key.verifying_key());

            let store = Arc::new(InMemoryEvidenceStore::new());

            if let (Some(signer), Some(pubkey_hex), Some(sig_hex)) =
                (approval_signer, approval_pubkey, approval_signature)
            {
                let pubkey_bytes = decode_fixed_hex::<32>(&pubkey_hex, "approval_pubkey")?;
                let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
                    .map_err(|e| anyhow::anyhow!("invalid approval_pubkey: {e}"))?;
                let sig_bytes = decode_fixed_hex::<64>(&sig_hex, "approval_signature")?.to_vec();
                keys.register(signer.clone(), verifying_key);

                let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
                store.insert(
                    approval_hash,
                    Evidence::Approval {
                        record_hash: approval_hash,
                        operation_id: op_id,
                        approvals: vec![SignerAttestation {
                            key_id: signer,
                            signature: sig_bytes,
                        }],
                    },
                );
            }

            let gate = ContainmentGate {
                policy_digest,
                policy: Box::new(JulesPolicy::new(policy_digest)),
                evidence: store.clone(),
                journal: journal.clone(),
                keys,
            };

            // Phase 1: Pre-dispatch authorization MUST succeed before any remote API call.
            let permit = match gate.authorize_dispatch(&intent) {
                GateDecision::Permit(permit) => permit,
                GateDecision::Reject(r) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("pre-dispatch gate rejected: {r}");
                }
                GateDecision::Allow { .. } => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("unexpected Allow decision during pre-dispatch phase");
                }
            };

            let api_key = match std::env::var("JULES_API_KEY") {
                Ok(key) => key,
                Err(err) => {
                    journal
                        .mark_failed_with_reason(op_id, format!("missing JULES_API_KEY: {err}"))?;
                    return Err(err.into());
                }
            };
            let client = JulesClient::new(api_key);

            let session =
                dispatch_and_record_session(&journal, &client, &permit, &prompt, &repo, &branch)
                    .await?;
            tracing::info!(session = %session.name, "sessão criada");
            let remote_result = async {
                let completed = client.wait_for_completion(&session.name, 120).await?;
                let (diff, diff_source) = client.extract_diff(&completed, &session.name).await?;
                let activities = client.get_activities(&session.name).await?;
                Ok::<_, anyhow::Error>((completed, diff, diff_source, activities))
            }
            .await;

            let (completed, diff, diff_source, activities) = match remote_result {
                Ok(res) => res,
                Err(err) => {
                    record_remote_execution_failure(&journal, op_id, &session, &err)?;
                    return Err(err);
                }
            };
            let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
                .into_iter()
                .map(Into::into)
                .collect();

            tracing::info!(diff_source = diff_source, "diff extracted");

            let completed_at = completed
                .update_time
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt: chrono::DateTime<chrono::FixedOffset>| {
                    Timestamp::from_secs(dt.timestamp())
                })
                .unwrap_or_else(Timestamp::now);

            let record = JulesWorkerRecord::from_session(
                session.name.clone(),
                &serde_json::json!({"plan": "from-activity"}),
                &diff,
                &tests,
                "google-cloud-soc2-iso27001",
                completed_at,
                op_id,
            )?;

            let wer = record.as_worker_execution_record(op_id, &tests, &worker_key)?;
            store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

            // Phase 2: Post-execution verification against the sealed DispatchPermit.
            match gate.verify_execution(&intent, &permit, Some(&wer)) {
                GateDecision::Allow { .. } => {}
                GateDecision::Reject(r) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("post-execution gate rejected: {r}");
                }
                GateDecision::Permit(_) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("unexpected Permit decision during post-execution phase");
                }
            }

            // Route review decision before committing MMR root and updating journal entry.
            let router = ReviewRouter::new(ReviewPolicy::default());
            let review_decision = router.decide(&record, &tests);
            tracing::info!(?review_decision, "review decision");

            let response = commit_review_outcome(
                &journal,
                op_id,
                review_decision,
                &session,
                &diff,
                &record,
                &wer,
            )?;
            println!("{}", String::from_utf8_lossy(&response));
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
    use arkhe_jules_journal::InMemoryJournal;
    use arkhe_jules_kernel::{approval_signing_payload, ContainmentRejection};
    use ed25519_dalek::Signer;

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

    #[test]
    fn cli_pre_dispatch_fails_without_approval_and_allows_with_signed_approval() {
        let policy_digest = ContentHash::hash(b"v1");
        let intent = sample_intent(WorkIntentType::RunJulesSession);
        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();

        let journal = Arc::new(InMemoryJournal::new());
        journal.admit_operation(op_id, params_digest).unwrap();

        let approver = SigningKey::from_bytes(&[7u8; 32]);
        let worker_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register("operator-1", approver.verifying_key());
        keys.register(JULES_MODULE_ID, worker_key.verifying_key());

        let store = Arc::new(InMemoryEvidenceStore::new());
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

        // With signed pre-dispatch approval, gate issues a sealed DispatchPermit.
        let sig_payload = approval_signing_payload(&approval_hash, &op_id);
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
        journal.mark_in_flight(op_id).unwrap();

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
        let wer = record
            .as_worker_execution_record(op_id, &tests, &worker_key)
            .unwrap();
        store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

        assert!(matches!(
            gate.verify_execution(&intent, &permit, Some(&wer)),
            GateDecision::Allow { .. }
        ));
    }

    #[test]
    fn cli_run_parses_default_and_custom_journal_path() {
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
            Cmd::Run { journal_path, .. } => {
                assert_eq!(journal_path, PathBuf::from(".arkhe-jules-journal.json"));
            }
            _ => panic!("expected Cmd::Run"),
        }

        let custom_cli = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--journal-path",
            "/tmp/custom-journal.json",
        ])
        .unwrap();
        match custom_cli.cmd {
            Cmd::Run { journal_path, .. } => {
                assert_eq!(journal_path, PathBuf::from("/tmp/custom-journal.json"));
            }
            _ => panic!("expected Cmd::Run"),
        }
    }

    fn issue_permit_for_intent(journal: &Arc<FileJournal>, intent: &WorkIntent) -> DispatchPermit {
        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();
        let policy_digest = ContentHash::hash(b"v1");
        assert_eq!(
            journal.admit_operation(op_id, params_digest).unwrap(),
            AdmissionResult::New
        );

        let approver = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register("operator-1", approver.verifying_key());

        let store = Arc::new(InMemoryEvidenceStore::new());
        let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
        let sig_payload = approval_signing_payload(&approval_hash, &op_id);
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

        let gate = ContainmentGate {
            policy_digest,
            policy: Box::new(JulesPolicy::new(policy_digest)),
            evidence: store,
            journal: journal.clone(),
            keys,
        };
        match gate.authorize_dispatch(intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        }
    }

    fn temp_journal_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "arkhe-jules-cli-test-{label}-{}-{}.json",
            std::process::id(),
            uuid::Uuid::new_v4()
        ))
    }

    fn cleanup_journal(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        let _ = std::fs::remove_file(PathBuf::from(lock));
    }

    #[tokio::test]
    async fn dispatch_permitted_session_rejects_mismatched_parameters_digest() {
        let path = temp_journal_path("digest-mismatch");
        let journal = Arc::new(FileJournal::open(&path).unwrap());
        let intent = build_run_intent("owner/repo", "main", "original prompt", None).unwrap();
        let permit = issue_permit_for_intent(&journal, &intent);

        let client = JulesClient::with_config(
            "test-key".into(),
            "http://127.0.0.1:9".into(),
            std::time::Duration::from_millis(100),
            std::time::Duration::from_millis(100),
        );

        let err =
            dispatch_permitted_session(&client, &permit, "tampered prompt", "owner/repo", "main")
                .await
                .unwrap_err();
        assert!(matches!(
            err,
            DispatchError::ParametersDigestMismatch { .. }
        ));
        assert!(!err.is_ambiguous());

        cleanup_journal(&path);
    }

    #[tokio::test]
    async fn create_session_error_classification_and_polling_metadata_preservation() {
        use arkhe_jules_journal::Status;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Ambiguous HTTP 500 -> ManualReconciliationRequired with failure_reason
        let listener_500 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_500 = listener_500.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener_500.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let path_500 = temp_journal_path("ambiguous-500");
        let journal_500 = Arc::new(FileJournal::open(&path_500).unwrap());
        let intent_500 = build_run_intent("owner/repo", "main", "prompt-500", None).unwrap();
        let permit_500 = issue_permit_for_intent(&journal_500, &intent_500);
        let client_500 = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr_500}"),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );

        assert!(dispatch_and_record_session(
            &journal_500,
            &client_500,
            &permit_500,
            "prompt-500",
            "owner/repo",
            "main",
        )
        .await
        .is_err());

        let entry_500 = journal_500
            .get_entry(&intent_500.operation_id())
            .unwrap()
            .unwrap();
        assert_eq!(entry_500.status, Status::ManualReconciliationRequired);
        assert!(entry_500
            .reconciliation
            .as_ref()
            .and_then(|m| m.failure_reason.as_deref())
            .is_some());
        cleanup_journal(&path_500);

        // 2. Definite HTTP 400 -> Failed with failure_reason
        let listener_400 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_400 = listener_400.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener_400.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let path_400 = temp_journal_path("definite-400");
        let journal_400 = Arc::new(FileJournal::open(&path_400).unwrap());
        let intent_400 = build_run_intent("owner/repo", "main", "prompt-400", None).unwrap();
        let permit_400 = issue_permit_for_intent(&journal_400, &intent_400);
        let client_400 = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr_400}"),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );

        assert!(dispatch_and_record_session(
            &journal_400,
            &client_400,
            &permit_400,
            "prompt-400",
            "owner/repo",
            "main",
        )
        .await
        .is_err());

        let entry_400 = journal_400
            .get_entry(&intent_400.operation_id())
            .unwrap()
            .unwrap();
        assert_eq!(entry_400.status, Status::Failed);
        cleanup_journal(&path_400);

        // 3. Successful create_session followed by polling failure retains session.name & session.url
        let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener_ok.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"name":"sessions/s-42","state":"IN_PROGRESS","url":"https://jules.example/sessions/s-42"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let path_poll = temp_journal_path("poll-failure");
        let journal_poll = Arc::new(FileJournal::open(&path_poll).unwrap());
        let intent_poll = build_run_intent("owner/repo", "main", "prompt-poll", None).unwrap();
        let permit_poll = issue_permit_for_intent(&journal_poll, &intent_poll);
        let client_poll = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr_ok}"),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );

        let session = dispatch_and_record_session(
            &journal_poll,
            &client_poll,
            &permit_poll,
            "prompt-poll",
            "owner/repo",
            "main",
        )
        .await
        .unwrap();

        let inflight_entry = journal_poll
            .get_entry(&intent_poll.operation_id())
            .unwrap()
            .unwrap();
        assert_eq!(inflight_entry.status, Status::InFlight);
        assert_eq!(
            inflight_entry
                .reconciliation
                .as_ref()
                .and_then(|m| m.session_name.as_deref()),
            Some("sessions/s-42")
        );

        let poll_err = anyhow::anyhow!("timeout after 120 polls");
        record_remote_execution_failure(
            &journal_poll,
            intent_poll.operation_id(),
            &session,
            &poll_err,
        )
        .unwrap();

        let failed_poll_entry = journal_poll
            .get_entry(&intent_poll.operation_id())
            .unwrap()
            .unwrap();
        assert_eq!(
            failed_poll_entry.status,
            Status::ManualReconciliationRequired
        );
        assert_eq!(
            failed_poll_entry.reconciliation,
            Some(ReconciliationMetadata {
                session_name: Some("sessions/s-42".into()),
                session_url: Some("https://jules.example/sessions/s-42".into()),
                failure_reason: Some("timeout after 120 polls".into()),
            })
        );
        cleanup_journal(&path_poll);
    }

    #[test]
    fn review_required_transitions_to_awaiting_review_instead_of_completed() {
        use arkhe_jules_journal::Status;

        let path = temp_journal_path("awaiting-review");
        let journal = Arc::new(FileJournal::open(&path).unwrap());
        let intent = build_run_intent("owner/repo", "main", "review prompt", None).unwrap();
        let op_id = intent.operation_id();
        journal
            .admit_operation(op_id, intent.parameters_digest())
            .unwrap();
        journal.mark_in_flight(op_id).unwrap();

        let worker_key = SigningKey::from_bytes(&[9u8; 32]);
        let tests = vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }];
        let record = JulesWorkerRecord::from_session(
            "sessions/review-99".into(),
            &serde_json::json!({"plan": "ok"}),
            "diff --git a/lib.rs b/lib.rs",
            &tests,
            "attest",
            Timestamp::from_secs(1_700_000_001),
            op_id,
        )
        .unwrap();
        let wer = record
            .as_worker_execution_record(op_id, &tests, &worker_key)
            .unwrap();
        let session = Session {
            name: "sessions/review-99".into(),
            id: Some("review-99".into()),
            state: "COMPLETED".into(),
            outputs: None,
            create_time: None,
            update_time: None,
            url: Some("https://jules.example/sessions/review-99".into()),
        };

        let router = ReviewRouter::new(ReviewPolicy::default());
        let decision = router.decide(&record, &tests);
        assert_eq!(decision, ReviewDecision::ReviewRequired);

        let payload = commit_review_outcome(
            &journal,
            op_id,
            decision,
            &session,
            "diff --git a/lib.rs b/lib.rs",
            &record,
            &wer,
        )
        .unwrap();

        assert_eq!(
            journal.get_status(&op_id).unwrap(),
            Some(Status::AwaitingReview)
        );
        assert_eq!(journal.get_response(&op_id).unwrap(), Some(payload));
        cleanup_journal(&path);
    }

    #[test]
    fn distinct_prompts_on_same_repo_branch_produce_distinct_operation_ids() {
        let intent_a = build_run_intent("owner/repo", "main", "prompt A", None).unwrap();
        let intent_b = build_run_intent("owner/repo", "main", "prompt B", None).unwrap();
        let intent_a_repeat = build_run_intent("owner/repo", "main", "prompt A", None).unwrap();

        assert_ne!(intent_a.operation_id(), intent_b.operation_id());
        assert_eq!(intent_a.operation_id(), intent_a_repeat.operation_id());

        // Explicit --idempotency-key pins request_identity across different prompts
        let keyed_a =
            build_run_intent("owner/repo", "main", "prompt A", Some("ticket-123")).unwrap();
        let keyed_b =
            build_run_intent("owner/repo", "main", "prompt B", Some("ticket-123")).unwrap();
        assert_eq!(keyed_a.operation_id(), keyed_b.operation_id());
        assert_ne!(keyed_a.parameters_digest(), keyed_b.parameters_digest());
    }
}
