use anyhow::Result;
use arkhe_jules_client::{session::Session, JulesClient};
use arkhe_jules_core::{
    CognitiveOperation, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType,
};
use arkhe_jules_journal::{AdmissionResult, FileJournal};
use arkhe_jules_kernel::{
    Binding, ContainmentGate, DispatchPermit, Evidence, EvidenceKindRequirement, GateDecision,
    GatePhase, InMemoryEvidenceStore, PolicyError, PolicyEvaluator, RequiredEvidence,
    SignerAttestation, TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord, JULES_MODULE_ID};
use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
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

/// Dispatch boundary requiring a sealed `DispatchPermit` before invoking `JulesClient::create_session`.
async fn dispatch_permitted_session(
    client: &JulesClient,
    permit: &DispatchPermit,
    prompt: &str,
    repo: &str,
    branch: &str,
) -> Result<Session> {
    tracing::info!(
        operation_id = %permit.operation_id(),
        policy_digest = %permit.policy_digest(),
        "dispatching permitted Jules session"
    );
    Ok(client.create_session(prompt, repo, branch).await?)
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
            journal_path,
        } => {
            let parameters_bytes = serde_json::to_vec(&serde_json::json!({
                "repo": repo,
                "branch": branch,
                "prompt": prompt,
            }))?;

            let intent = WorkIntent {
                requested_by: Did("did:arkhe:user".into()),
                intent_type: WorkIntentType::RunJulesSession,
                target: ContentHash::hash(repo.as_bytes()),
                parameters: parameters_bytes,
                context: vec![],
                request_identity: RequestIdentity(ContentHash::hash(
                    format!("{}:{}", repo, branch).as_bytes(),
                )),
                created_at: Timestamp::now(),
            };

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
                    journal.mark_failed(op_id)?;
                    return Err(err.into());
                }
            };
            let client = JulesClient::new(api_key);

            let session =
                match dispatch_permitted_session(&client, &permit, &prompt, &repo, &branch).await {
                    Ok(session) => session,
                    Err(err) => {
                        journal.mark_failed(op_id)?;
                        return Err(err);
                    }
                };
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
                    journal.mark_manual_reconciliation(op_id)?;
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

            // Route review decision before committing MMR root and completing journal entry.
            let router = ReviewRouter::new(ReviewPolicy::default());
            let review_decision = router.decide(&record, &tests);
            tracing::info!(?review_decision, "review decision");

            if review_decision == ReviewDecision::AutoReject {
                journal.mark_failed(op_id)?;
                anyhow::bail!("review router rejected execution result");
            }

            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);
            let response = serde_json::to_vec(&serde_json::json!({
                "review_decision": review_decision,
                "record": record,
                "wer": wer,
                "mmr_root": mmr.root(),
            }))?;
            journal.mark_completed(op_id, response.clone())?;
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
}
