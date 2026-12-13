use anyhow::{Context, Result};
use arkhe_jules_core::{
    ApprovalSubmission, DaemonRequest, DaemonResponse, RunSessionRequest, RunSessionResult,
    DEFAULT_DAEMON_SOCKET_PATH, MAX_IPC_FRAME_BYTES,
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
        approvals,
    }))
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

    let mut stream = UnixStream::connect(socket_path).await.with_context(|| {
        format!(
            "falha ao conectar ao arkhe-jules-daemon em {}",
            socket_path.display()
        )
    })?;

    let req_len = u32::try_from(payload.len())?;
    stream.write_all(&req_len.to_be_bytes()).await?;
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
    match response {
        DaemonResponse::Ok(result) => Ok(*result),
        DaemonResponse::Health(_) => {
            anyhow::bail!("resposta Health inesperada do arkhe-jules-daemon");
        }
        DaemonResponse::Error { code, message } => {
            anyhow::bail!("arkhe-jules-daemon rejeitou a solicitação [{code}]: {message}");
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
            approval_signature,
            socket,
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

    #[test]
    fn cli_run_parses_thin_client_arguments_and_socket_path() {
        let sig_hex = "ab".repeat(64);
        let parsed = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--branch",
            "develop",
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

        match parsed.cmd {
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
