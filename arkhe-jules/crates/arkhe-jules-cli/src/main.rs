use anyhow::Result;
use arkhe_jules_client::JulesClient;
use arkhe_jules_core::{RequestIdentity, Timestamp};
use arkhe_jules_journal::{AdmissionResult, InMemoryJournal};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord};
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
                .map(|dt| Timestamp::from_secs(dt.timestamp()))
                .unwrap_or_else(Timestamp::now);

            let record = JulesWorkerRecord::from_session(
                session.name.clone(),
                &serde_json::json!({"plan": "from-activity"}),
                &diff,
                &tests,
                "google-cloud-soc2-iso27001",
                completed_at,
            )?;

            let wer = record.as_worker_execution_record(op_id, &tests)?;

            let mut store = InMemoryEvidenceStore::new();
            store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

            let gate = ContainmentGate {
                policy_digest: arkhe_jules_core::ContentHash::hash(b"v1"),
                policy: Box::new(JulesPolicy { operation_id: op_id }),
                evidence: Box::new(store),
            };

            match gate.authorize(&intent, Some(&wer), &JournalConfirmation {
                operation_id: op_id,
                parameters_digest: params_digest,
                status: JournalStatus::New,
            }) {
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
