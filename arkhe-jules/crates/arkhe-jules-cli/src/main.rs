use anyhow::{Context, Result};
use arkhe_jules_core::{
    canonical_session_parameters, canonical_session_parameters_digest, CognitiveOperation,
    ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType,
    WorkerExecutionRecord,
};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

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
        /// Identificador do signatário de aprovação registrado no trust root do daemon.
        #[arg(long)]
        approval_signer: Option<String>,
        /// Assinatura Ed25519 (64 bytes em hex) sobre o payload canônico de aprovação.
        #[arg(long)]
        approval_signature: Option<String>,
        /// Caminho do socket Unix restrito do arkhe-jules-daemon.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')]
        hashes: Vec<String>,
    },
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

fn build_run_request(
    repo: String,
    branch: String,
    prompt: String,
    approval_signer: Option<String>,
    approval_signature: Option<String>,
) -> Result<DaemonRequest> {
    let approvals = match (approval_signer, approval_signature) {
        (Some(key_id), Some(signature_hex)) => {
            // Validate 64-byte hex format locally before sending to daemon.
            let _ = decode_fixed_hex::<64>(&signature_hex, "approval_signature")?;
            vec![ApprovalSubmission {
                key_id,
                signature_hex,
            }]
        }
        GateDecision::Permit(_) => {
            journal.mark_failed_with_reason(
                op_id,
                "unexpected Permit decision during post-execution phase",
            )?;
            anyhow::bail!("unexpected Permit decision during post-execution phase");
        }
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

async fn send_daemon_request(
    socket_path: &Path,
    request: &DaemonRequest,
) -> Result<RunSessionResult> {
    let payload = serde_json::to_vec(request)?;
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        anyhow::bail!(
            "tamanho da requisição IPC ({} bytes) excede o limite de {} bytes",
            payload.len(),
            MAX_IPC_FRAME_BYTES
        );
    }

    Ok(outcomes)
}

    let req_len = u32::try_from(payload.len())?;
    stream.write_all(&req_len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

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
            approval_signature,
            journal_path,
        } => {
            let socket_path = socket
                .or_else(|| std::env::var("ARKHE_JULES_SOCKET").ok().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_SOCKET_PATH));
            let request =
                build_run_request(repo, branch, prompt, approval_signer, approval_signature)?;
            let result = send_daemon_request(&socket_path, &request).await?;
            println!("{}", serde_json::to_string(&result)?);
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

    #[tokio::test]
    async fn local_worker_signer_produces_verifiable_64_byte_ed25519_signature() {
        let worker_key = SigningKey::from_bytes(&[42u8; 32]);
        let signer = LocalWorkerSigner::new(&worker_key);
        let digest = ContentHash::hash(b"worker-record-digest");

        let vk = signer.verifying_key().await.unwrap();
        assert_eq!(vk, worker_key.verifying_key());

        let signed = signer.sign_digest(digest.as_bytes()).await.unwrap();
        assert_eq!(signed.signature.len(), 64);
        assert_eq!(signed.key_version, signer.key_version());

        let sig_bytes: [u8; 64] = signed.signature.try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        vk.verify_strict(digest.as_bytes(), &signature).unwrap();
    }

    #[test]
    fn different_prompts_on_same_branch_produce_distinct_operation_ids_without_conflict() {
        let intent_a = build_run_intent(
            "owner/repo",
            "main",
            "fix memory leak",
            None,
            Timestamp::from_secs(1_700_000_000),
        );
        let intent_b = build_run_intent(
            "owner/repo",
            "main",
            "add retry backoff",
            None,
            Timestamp::from_secs(1_700_000_001),
        );
        assert_ne!(intent_a.operation_id(), intent_b.operation_id());

        let db_path = unique_db_path("distinct-prompts");
        let journal = SqliteJournal::open(&db_path).unwrap();
        assert_eq!(
            journal
                .admit_operation(intent_a.operation_id(), intent_a.parameters_digest())
                .unwrap(),
            AdmissionResult::New
        );
        assert_eq!(
            journal
                .admit_operation(intent_b.operation_id(), intent_b.parameters_digest())
                .unwrap(),
            AdmissionResult::New
        );
        let _ = std::fs::remove_file(&db_path);
    }

        let with_worker_key = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--worker-signing-key",
            "11".repeat(32).as_str(),
        ]);
        assert!(
            with_worker_key.is_err(),
            "--worker-signing-key must be removed from CLI"
        );
    }

        let custom_cli = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--approval-signer",
            "approver-1",
            "--approval-signature",
            &sig_hex,
            "--socket",
            "/tmp/test-daemon.sock",
        ])
        .unwrap();
        match custom_cli.cmd {
            Cmd::Run {
                repo,
                branch,
                prompt,
                approval_signer,
                approval_signature,
                socket,
            } => {
                assert_eq!(repo, "owner/repo");
                assert_eq!(branch, "develop");
                assert_eq!(prompt, "fix bug");
                assert_eq!(approval_signer.as_deref(), Some("approver-1"));
                assert_eq!(approval_signature.as_deref(), Some(sig_hex.as_str()));
                assert_eq!(socket, Some(PathBuf::from("/tmp/test-daemon.sock")));
            }
            _ => panic!("expected Cmd::Run"),
        }
    }

    #[test]
    fn build_run_request_validates_paired_approval_arguments() {
        let missing_sig = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix".into(),
            Some("approver-1".into()),
            None,
        )
        .await
        .unwrap_err();
        assert!(missing_sig.to_string().contains("--approval-signer"));

        let sig_hex = "cd".repeat(64);
        let missing_signer = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix".into(),
            None,
            Some(sig_hex.clone()),
        )
        .unwrap_err();
        assert!(missing_signer.to_string().contains("--approval-signer"));

        let req = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix".into(),
            Some("approver-1".into()),
            Some(sig_hex.clone()),
        )
        .unwrap();
        assert_eq!(
            req,
            DaemonRequest::RunSession(RunSessionRequest {
                repo: "owner/repo".into(),
                branch: "main".into(),
                prompt: "fix".into(),
                approvals: vec![ApprovalSubmission {
                    key_id: "approver-1".into(),
                    signature_hex: sig_hex,
                }],
            })
        );
    }

    #[tokio::test]
    async fn send_daemon_request_rejects_oversized_ipc_frame() {
        let oversized_prompt = "a".repeat(MAX_IPC_FRAME_BYTES + 1);
        let req = DaemonRequest::RunSession(RunSessionRequest {
            repo: "owner/repo".into(),
            branch: "main".into(),
            prompt: oversized_prompt,
            approvals: vec![],
        });
        let err = send_daemon_request(Path::new("/tmp/nonexistent-arkhe-jules.sock"), &req)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("excede o limite"));
    }
}
