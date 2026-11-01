use anyhow::Result;
use arkhe_jules_client::JulesClient;
use arkhe_jules_core::{CognitiveOperation, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType};
use arkhe_jules_journal::{AdmissionResult, InMemoryJournal};
use arkhe_jules_kernel::policy::PolicyError;
use arkhe_jules_kernel::{
    Binding, ContainmentGate, Evidence, EvidenceKindRequirement, InMemoryEvidenceStore,
    JournalConfirmation, JournalStatus, PolicyEvaluator, RequiredEvidence,
};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord, JULES_MODULE_ID};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "arkhe-jules", version, about = "Arkhe kernel applied to Jules sessions")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Executa uma sessão Jules e produz um JulesWorkerRecord (completo end-to-end).
    Run {
        #[arg(long)] repo: String,
        #[arg(long, default_value = "main")] branch: String,
        #[arg(long)] prompt: String,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')] hashes: Vec<String>,
    },
}

pub struct JulesPolicy {
    pub expected_evidence_hash: ContentHash,
}

impl PolicyEvaluator for JulesPolicy {
    fn required_evidence(
        &self,
        _intent: &WorkIntent,
        _policy_digest: &ContentHash,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        Ok(vec![RequiredEvidence {
            evidence_kind: EvidenceKindRequirement::WorkerExecution {
                allowed_modules: vec![JULES_MODULE_ID.to_string()],
                allowed_operations: vec![CognitiveOperation::Decide],
                binding: Binding::OperationId,
            },
            evidence_hash: self.expected_evidence_hash,
        }])
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::from_default_env(),
    ).init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { repo, branch, prompt } => {
            let api_key = std::env::var("JULES_API_KEY")?;
            let client = JulesClient::new(api_key);

            let parameters_bytes = serde_json::to_vec(&serde_json::json!({
                "repo": repo,
                "branch": branch,
                "prompt": prompt,
            }))?;

            let intent = WorkIntent {
                requested_by: Did("did:arkhe:user".into()),
                intent_type: WorkIntentType::RunJulesSession,
                target: ContentHash::hash(repo.as_bytes()),
                parameters: parameters_bytes.clone(),
                context: vec![],
                request_identity: RequestIdentity(ContentHash::hash(format!("{}:{}", repo, branch).as_bytes())),
                created_at: Timestamp::now(),
            };

            let op_id = intent.operation_id();
            let params_digest = intent.parameters_digest();

            let journal = InMemoryJournal::new();
            let admission = journal.admit_operation(op_id, params_digest);
            let journal_status = match admission {
                AdmissionResult::New => JournalStatus::New,
                AdmissionResult::RetryIdempotent { .. } => JournalStatus::RetryIdempotent,
                AdmissionResult::Conflict { .. } => {
                    anyhow::bail!("operation journal conflict");
                }
            };

            let session = client.create_session(&prompt, &repo, &branch).await?;
            tracing::info!(session = %session.name, "sessão criada");
            let completed = client.wait_for_completion(&session.name, 120).await?;
            let (diff, diff_source) = client.extract_diff(&completed, &session.name).await?;
            let activities = client.get_activities(&session.name).await?;
            let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
                .into_iter().map(Into::into).collect();

            tracing::info!(diff_source = diff_source, "diff extracted");

            let completed_at = completed.update_time
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt: chrono::DateTime<chrono::FixedOffset>| Timestamp::from_secs(dt.timestamp()))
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

            let wer = record.as_worker_execution_record(op_id, &tests)?;

            let store = InMemoryEvidenceStore::new();
            store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

            let gate = ContainmentGate {
                policy_digest: ContentHash::hash(b"v1"),
                policy: Box::new(JulesPolicy { expected_evidence_hash: wer.record_hash }),
                evidence: Box::new(store),
            };

            let confirmation = JournalConfirmation {
                operation_id: op_id,
                parameters_digest: params_digest,
                status: journal_status,
            };

            match gate.authorize(&intent, Some(&wer), &confirmation) {
                arkhe_jules_kernel::GateDecision::Allow { .. } => {}
                arkhe_jules_kernel::GateDecision::Reject(r) => {
                    journal.mark_failed(op_id);
                    anyhow::bail!("gate rejected: {r}");
                }
            }

            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);
            let response = serde_json::to_vec(&serde_json::json!({
                "record": record,
                "wer": wer,
                "mmr_root": mmr.root(),
            }))?;
            journal.mark_completed(op_id, response.clone());
            println!("{}", String::from_utf8_lossy(&response));
        }
        Cmd::Mmr { hashes } => {
            let mut m = arkhe_jules_wormgraph::Mmr::new();
            for h in hashes {
                let bytes = hex::decode(&h)?;
                if bytes.len() != 32 { anyhow::bail!("hash must be 32 bytes"); }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                m.append(arkhe_jules_core::ContentHash(arr));
            }
            println!("{}", m.root());
        }
    }
    Ok(())
}
