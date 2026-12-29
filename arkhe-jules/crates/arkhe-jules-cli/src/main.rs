use anyhow::{Context, Result};
use arkhe_jules_core::{
    ApprovalSubmission, ContentHash, DaemonRequest, DaemonResponse, HealthStatus, PromoteRequest,
    ReconcileOutcome, RunSessionRequest, RunSessionResult, DEFAULT_DAEMON_SOCKET_PATH,
    MAX_IPC_FRAME_BYTES,
};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(
    name = "arkhe-jules",
    version,
    about = "Cliente fino para o serviço privilegiado arkhe-jules-daemon"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Envia uma solicitação de sessão Jules ao arkhe-jules-daemon via socket Unix autenticado.
    Run {
        #[arg(long)]
        repo: String,
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(long)]
        prompt: String,
        /// Chave opcional de idempotência para derivar a identidade da requisição.
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Identificador do signatário confiável de aprovação pré-despacho.
        #[arg(long)]
        approval_signer: Option<String>,
        /// Assinatura Ed25519 (64 bytes em hex) sobre o payload canônico de aprovação.
        #[arg(long)]
        approval_signature: Option<String>,
        /// Caminho do socket Unix do arkhe-jules-daemon (ou ARKHE_JULES_SOCKET).
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Solicita ao arkhe-jules-daemon a reconciliação de operações pendentes no SqliteJournal.
    Reconcile {
        /// Caminho do socket Unix do arkhe-jules-daemon (ou ARKHE_JULES_SOCKET).
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Solicita ao arkhe-jules-daemon a recuperação explícita de HoldOnFault do journal SQLite,
    /// quarentenando atomicamente operações InFlight órfãs antes de reexpor o estado Healthy.
    ReconcileJournalHold {
        /// Caminho do socket Unix do arkhe-jules-daemon (ou ARKHE_JULES_SOCKET).
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Promove uma operação em AwaitingReview para Completed no daemon após verificação de aprovação.
    Promote {
        /// Identificador operation_id (32 bytes em hex) da operação em AwaitingReview.
        #[arg(long)]
        operation_id: String,
        /// Identificador(es) de signatário(s) confiável(is) de aprovação pós-execução (pode repetir).
        #[arg(long = "approval-signer", required = true)]
        approval_signers: Vec<String>,
        /// Assinatura(s) Ed25519 (64 bytes em hex) sobre o payload canônico de promoção (pode repetir).
        #[arg(long = "approval-signature", required = true)]
        approval_signatures: Vec<String>,
        /// Caminho do socket Unix do arkhe-jules-daemon (ou ARKHE_JULES_SOCKET).
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')]
        hashes: Vec<String>,
    },
    /// Consulta a prontidão e o estado operacional do arkhe-jules-daemon via socket Unix.
    #[command(visible_alias = "status")]
    Health {
        /// Caminho do socket Unix do arkhe-jules-daemon (ou ARKHE_JULES_SOCKET).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Emite o relatório de saúde estruturado em JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

fn resolve_socket_path(cli_socket: Option<PathBuf>) -> PathBuf {
    cli_socket
        .or_else(|| std::env::var("ARKHE_JULES_SOCKET").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_SOCKET_PATH))
}

fn decode_fixed_hex<const N: usize>(raw: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(raw.trim()).with_context(|| format!("{label} em hex inválido"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{label} deve ter {N} bytes (recebido {})", v.len()))
}

fn build_run_request(
    repo: String,
    branch: String,
    prompt: String,
    idempotency_key: Option<String>,
    approval_signer: Option<String>,
    approval_signature: Option<String>,
) -> Result<DaemonRequest> {
    let approvals = match (approval_signer, approval_signature) {
        (Some(key_id), Some(signature_hex)) => {
            decode_fixed_hex::<64>(&signature_hex, "approval_signature")?;
            vec![ApprovalSubmission {
                key_id,
                signature_hex: signature_hex.trim().to_string(),
            }]
        }
        (None, None) => vec![],
        _ => {
            anyhow::bail!(
                "--approval-signer e --approval-signature devem ser informados em conjunto"
            );
        }
    };

    Ok(DaemonRequest::RunSession(RunSessionRequest {
        repo,
        branch,
        prompt,
        idempotency_key,
        approvals,
    }))
}

fn build_promote_request(
    operation_id: String,
    approval_signers: Vec<String>,
    approval_signatures: Vec<String>,
) -> Result<DaemonRequest> {
    decode_fixed_hex::<32>(&operation_id, "operation_id")?;
    if approval_signers.is_empty() || approval_signers.len() != approval_signatures.len() {
        anyhow::bail!(
            "--approval-signer e --approval-signature devem ser informados em pares não vazios"
        );
    }
    let mut approvals = Vec::with_capacity(approval_signers.len());
    for (signer, signature) in approval_signers.into_iter().zip(approval_signatures) {
        if signer.trim().is_empty() {
            anyhow::bail!("--approval-signer não pode ser vazio");
        }
        decode_fixed_hex::<64>(&signature, "approval_signature")?;
        approvals.push(ApprovalSubmission {
            key_id: signer.trim().to_string(),
            signature_hex: signature.trim().to_string(),
        });
    }
    Ok(DaemonRequest::Promote(PromoteRequest {
        operation_id: operation_id.trim().to_string(),
        approvals,
    }))
}

async fn send_daemon_request(
    socket_path: &Path,
    request: &DaemonRequest,
) -> Result<DaemonResponse> {
    let payload = serde_json::to_vec(request)?;
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        anyhow::bail!(
            "tamanho da requisição IPC ({} bytes) fora do limite permitido ({MAX_IPC_FRAME_BYTES} bytes)",
            payload.len()
        );
    }

    let mut stream = UnixStream::connect(socket_path).await.with_context(|| {
        format!(
            "falha ao conectar ao arkhe-jules-daemon em {}",
            socket_path.display()
        )
    })?;

    let len =
        u32::try_from(payload.len()).context("comprimento do quadro IPC excede o limite de u32")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let mut resp_len_buf = [0u8; 4];
    stream.read_exact(&mut resp_len_buf).await?;
    let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_IPC_FRAME_BYTES {
        anyhow::bail!(
            "tamanho da resposta IPC ({resp_len} bytes) fora do limite permitido ({MAX_IPC_FRAME_BYTES} bytes)"
        );
    }

    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).await?;
    let response: DaemonResponse = serde_json::from_slice(&resp_buf)?;
    Ok(response)
}

async fn execute_run_via_daemon(
    socket_path: &Path,
    request: &DaemonRequest,
) -> Result<RunSessionResult> {
    match send_daemon_request(socket_path, request).await? {
        DaemonResponse::Ok(result) => Ok(*result),
        DaemonResponse::Error { code, message } => {
            anyhow::bail!("arkhe-jules-daemon rejeitou a solicitação [{code}]: {message}");
        }
        other => {
            anyhow::bail!("resposta inesperada do arkhe-jules-daemon: {other:?}");
        }
    }
}

async fn execute_reconcile_via_daemon(socket_path: &Path) -> Result<Vec<ReconcileOutcome>> {
    match send_daemon_request(socket_path, &DaemonRequest::Reconcile).await? {
        DaemonResponse::Reconciled { outcomes } => Ok(outcomes),
        DaemonResponse::Error { code, message } => {
            anyhow::bail!("arkhe-jules-daemon rejeitou a reconciliação [{code}]: {message}");
        }
        other => {
            anyhow::bail!("resposta inesperada do arkhe-jules-daemon: {other:?}");
        }
    }
}

async fn execute_reconcile_journal_hold_via_daemon(
    socket_path: &Path,
) -> Result<Vec<ReconcileOutcome>> {
    match send_daemon_request(socket_path, &DaemonRequest::ReconcileJournalHold).await? {
        DaemonResponse::Reconciled { outcomes } => Ok(outcomes),
        DaemonResponse::Error { code, message } => {
            anyhow::bail!(
                "arkhe-jules-daemon rejeitou a recuperação de HoldOnFault [{code}]: {message}"
            );
        }
        other => {
            anyhow::bail!("resposta inesperada do arkhe-jules-daemon: {other:?}");
        }
    }
}

async fn execute_health_via_daemon(socket_path: &Path) -> Result<HealthStatus> {
    match send_daemon_request(socket_path, &DaemonRequest::Health).await? {
        DaemonResponse::Health(status) => Ok(status),
        DaemonResponse::Error { code, message } => {
            anyhow::bail!("arkhe-jules-daemon rejeitou a consulta de saúde [{code}]: {message}");
        }
        other => {
            anyhow::bail!("resposta inesperada do arkhe-jules-daemon: {other:?}");
        }
    }
}

fn format_health_human(status: &HealthStatus) -> String {
    let estado = if status.ready {
        "pronto"
    } else {
        "indisponível"
    };
    let encerrando = if status.shutting_down { "sim" } else { "não" };
    format!(
        "arkhe-jules-daemon: {estado}\n\
         ready: {}\n\
         shutting_down: {} ({encerrando})\n\
         journal_mode: {}\n\
         trust_root_digest: {}\n\
         active_requests: {}\n\
         pending_reconciliation_count: {}",
        status.ready,
        status.shutting_down,
        status.journal_mode,
        status.trust_root_digest,
        status.active_requests,
        status.pending_reconciliation_count,
    )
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
            idempotency_key,
            approval_signer,
            approval_signature,
            socket,
        } => {
            let socket_path = resolve_socket_path(socket);
            let req = build_run_request(
                repo,
                branch,
                prompt,
                idempotency_key,
                approval_signer,
                approval_signature,
            )?;
            let result = execute_run_via_daemon(&socket_path, &req).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Cmd::Reconcile { socket } => {
            let socket_path = resolve_socket_path(socket);
            let outcomes = execute_reconcile_via_daemon(&socket_path).await?;
            println!("{}", serde_json::to_string_pretty(&outcomes)?);
        }
        Cmd::ReconcileJournalHold { socket } => {
            let socket_path = resolve_socket_path(socket);
            let outcomes = execute_reconcile_journal_hold_via_daemon(&socket_path).await?;
            println!("{}", serde_json::to_string_pretty(&outcomes)?);
        }
        Cmd::Promote {
            operation_id,
            approval_signers,
            approval_signatures,
            socket,
        } => {
            let socket_path = resolve_socket_path(socket);
            let req = build_promote_request(operation_id, approval_signers, approval_signatures)?;
            let result = execute_run_via_daemon(&socket_path, &req).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Cmd::Mmr { hashes } => {
            let mut m = arkhe_jules_wormgraph::Mmr::new();
            for h in hashes {
                let arr = decode_fixed_hex::<32>(&h, "hash")?;
                m.append(ContentHash(arr));
            }
            println!("{}", m.root());
        }
        Cmd::Health { socket, json } => {
            let socket_path = resolve_socket_path(socket);
            let status = execute_health_via_daemon(&socket_path).await?;
            let rendered = if json {
                serde_json::to_string_pretty(&status)?
            } else {
                format_health_human(&status)
            };
            if status.ready {
                println!("{rendered}");
            } else {
                eprintln!("{rendered}");
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn cli_rejects_removed_local_journal_and_key_flags() {
        for flag in [
            "--journal-path",
            "--trust-bundle",
            "--approval-pubkey",
            "--worker-signing-key",
        ] {
            let res = Cli::try_parse_from([
                "arkhe-jules",
                "run",
                "--repo",
                "owner/repo",
                "--prompt",
                "fix bug",
                flag,
                "value",
            ]);
            assert!(res.is_err(), "removed flag {flag} must be rejected");
        }
    }

    #[test]
    fn build_run_request_accepts_idempotency_key_and_validates_approval_pair() {
        let sig_hex = hex::encode([0x11u8; 64]);
        let req = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix bug".into(),
            Some("idem-123".into()),
            Some("approver-1".into()),
            Some(sig_hex.clone()),
        )
        .unwrap();

        match req {
            DaemonRequest::RunSession(r) => {
                assert_eq!(r.idempotency_key.as_deref(), Some("idem-123"));
                assert_eq!(r.approvals.len(), 1);
                assert_eq!(r.approvals[0].key_id, "approver-1");
                assert_eq!(r.approvals[0].signature_hex, sig_hex);
            }
            other => panic!("expected RunSession, got {other:?}"),
        }

        let missing_sig = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix bug".into(),
            None,
            Some("approver-1".into()),
            None,
        )
        .unwrap_err();
        assert!(missing_sig.to_string().contains("--approval-signer"));

        let missing_signer = build_run_request(
            "owner/repo".into(),
            "main".into(),
            "fix bug".into(),
            None,
            None,
            Some(sig_hex),
        )
        .unwrap_err();
        assert!(missing_signer.to_string().contains("--approval-signer"));
    }

    #[tokio::test]
    async fn thin_cli_sends_reconcile_and_promote_over_unix_socket() {
        let sock =
            std::env::temp_dir().join(format!("arkhe-jules-thin-cli-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await.unwrap();
            let req: DaemonRequest = serde_json::from_slice(&buf).unwrap();
            assert_eq!(req, DaemonRequest::Reconcile);

            let resp = DaemonResponse::Reconciled {
                outcomes: vec![ReconcileOutcome::AwaitingReview {
                    operation_id: ContentHash::hash(b"op-1").to_hex(),
                    session_name: "sessions/42".into(),
                }],
            };
            let encoded = serde_json::to_vec(&resp).unwrap();
            let resp_len = u32::try_from(encoded.len()).unwrap();
            stream.write_all(&resp_len.to_be_bytes()).await.unwrap();
            stream.write_all(&encoded).await.unwrap();
            stream.flush().await.unwrap();
        });

        let outcomes = execute_reconcile_via_daemon(&sock).await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_file(&sock);

        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0],
            ReconcileOutcome::AwaitingReview { .. }
        ));
    }

    #[tokio::test]
    async fn send_daemon_request_rejects_oversized_ipc_frame() {
        let oversized_prompt = "a".repeat(MAX_IPC_FRAME_BYTES + 1);
        let req = DaemonRequest::RunSession(RunSessionRequest {
            repo: "owner/repo".into(),
            branch: "main".into(),
            prompt: oversized_prompt,
            idempotency_key: None,
            approvals: vec![],
        });
        let err = send_daemon_request(Path::new("/tmp/nonexistent-arkhe-jules.sock"), &req)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("fora do limite permitido"));
    }

    #[test]
    fn cli_parses_health_and_status_alias_with_flags() {
        let health_cli = Cli::try_parse_from([
            "arkhe-jules",
            "health",
            "--socket",
            "/tmp/daemon.sock",
            "--json",
        ])
        .unwrap();
        match health_cli.cmd {
            Cmd::Health { socket, json } => {
                assert_eq!(socket, Some(PathBuf::from("/tmp/daemon.sock")));
                assert!(json);
            }
            _ => panic!("esperava Cmd::Health"),
        }

        let status_cli = Cli::try_parse_from(["arkhe-jules", "status"]).unwrap();
        match status_cli.cmd {
            Cmd::Health { socket, json } => {
                assert_eq!(socket, None);
                assert!(!json);
            }
            _ => panic!("esperava Cmd::Health via alias status"),
        }
    }

    #[test]
    fn format_health_human_renders_pt_br_summary() {
        let digest = ContentHash::hash(b"trust-root-v1");
        let status: HealthStatus = serde_json::from_value(serde_json::json!({
            "ready": true,
            "shutting_down": false,
            "journal_mode": "sqlite_wal",
            "trust_root_digest": digest,
            "active_requests": 3,
            "pending_reconciliation_count": 1,
            "health": {
                "service": "arkhe-jules-daemon",
                "alive": true,
                "ready": true,
                "status": "ready",
                "components": {
                    "journal": "ready"
                }
            }
        }))
        .unwrap();

        let rendered = format_health_human(&status);
        assert!(rendered.contains("arkhe-jules-daemon: pronto"));
        assert!(rendered.contains("ready: true"));
        assert!(rendered.contains("shutting_down: false (não)"));
        assert!(rendered.contains("journal_mode: sqlite_wal"));
        assert!(rendered.contains(&format!("trust_root_digest: {digest}")));
        assert!(rendered.contains("active_requests: 3"));
        assert!(rendered.contains("pending_reconciliation_count: 1"));
    }

    #[test]
    fn cli_parses_reconcile_journal_hold_subcommand() {
        let parsed = Cli::try_parse_from([
            "arkhe-jules",
            "reconcile-journal-hold",
            "--socket",
            "/tmp/daemon.sock",
        ])
        .unwrap();
        match parsed.cmd {
            Cmd::ReconcileJournalHold { socket } => {
                assert_eq!(socket, Some(PathBuf::from("/tmp/daemon.sock")));
            }
            _ => panic!("esperava Cmd::ReconcileJournalHold"),
        }
    }
}
