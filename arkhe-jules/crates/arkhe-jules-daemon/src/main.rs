use anyhow::{Context, Result};
use arkhe_jules_core::{ContentHash, DaemonResponse, DEFAULT_DAEMON_SOCKET_PATH};
use arkhe_jules_daemon::{
    bind_restricted_unix_listener, check_daemon_health, run_unix_server_with_shutdown,
    shutdown_signal, DaemonJournal, DaemonService, HttpKmsSigner, JournalBackend,
    JulesSessionExecutor, PeerAuthPolicy, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
};
use arkhe_jules_kernel::TrustRootManifest;
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::{UnixSafetyPlaneClient, DEFAULT_SIDECAR_TIMEOUT};
use arkhe_jules_verifier::{SandboxVerificationRunner, SandboxVerifierConfig};
use clap::{Parser, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "arkhe-jules-daemon",
    version,
    about = "Serviço privilegiado de contenção e assinatura via KMS externo para sessões Jules"
)]
struct DaemonCli {
    /// Caminho do socket Unix restrito para comunicação com o CLI.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Backend de persistência do journal durável (`sqlite` padrão, `file` para compatibilidade legada).
    #[arg(long, value_enum)]
    journal_backend: Option<JournalBackend>,
    /// Caminho do arquivo de journal durável de operações.
    #[arg(long)]
    journal_path: Option<PathBuf>,
    /// Tempo máximo em segundos para drenar conexões IPC ativas durante o encerramento gracioso.
    #[arg(long)]
    shutdown_timeout_secs: Option<u64>,
    /// Caminho para o manifesto de trust root assinado e versionado.
    #[arg(long)]
    trust_root_manifest: Option<PathBuf>,
    /// Chave pública Ed25519 raiz (32 bytes em hex) fixada no host para verificar o manifesto de trust root.
    #[arg(long)]
    root_pubkey_hex: Option<String>,
    /// Endpoint HTTP/TLS do serviço externo de KMS/HSM para assinatura de registros do worker.
    #[arg(long)]
    kms_endpoint: Option<String>,
    /// Identificador da versão da chave no KMS/HSM.
    #[arg(long)]
    kms_key_version: Option<String>,
    /// Token bearer opcional para autenticação junto ao KMS/HSM.
    #[arg(long)]
    kms_bearer_token: Option<String>,
    /// Verifica a prontidão do daemon em execução via IPC e encerra com código 0/1.
    #[arg(long, default_value_t = false)]
    check_health: bool,
    /// Caminho do socket Unix do sidecar isolado de plano de segurança semântico.
    #[arg(long)]
    safety_sidecar_socket: Option<PathBuf>,
    /// Tempo limite em milissegundos para chamadas ao sidecar de segurança.
    #[arg(long)]
    safety_sidecar_timeout_ms: Option<u64>,
    /// Chave privada Ed25519 (32 bytes em hex) do verificador independente de sandbox (ou ARKHE_VERIFIER_SIGNING_KEY_HEX).
    #[arg(long)]
    verifier_signing_key_hex: Option<String>,
    /// Identificador da chave do verificador no TrustRootManifest.
    #[arg(long, default_value = "verifier-sandbox-v1")]
    verifier_key_id: String,
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
    /// Permite autoaceitação quando a política e todos os testes aprovarem.
    #[arg(long, default_value_t = false)]
    auto_accept: bool,
}

fn require_arg_or_env(arg: Option<String>, env_var: &str) -> Result<String> {
    if let Some(val) = arg {
        return Ok(val);
    }
    std::env::var(env_var)
        .with_context(|| format!("parâmetro obrigatório ausente (defina via flag ou {env_var})"))
}

fn require_path_or_env(arg: Option<PathBuf>, env_var: &str) -> Result<PathBuf> {
    if let Some(val) = arg {
        return Ok(val);
    }
    std::env::var(env_var)
        .map(PathBuf::from)
        .with_context(|| format!("caminho obrigatório ausente (defina via flag ou {env_var})"))
}

fn resolve_journal_backend(cli_backend: Option<JournalBackend>) -> Result<JournalBackend> {
    if let Some(backend) = cli_backend {
        return Ok(backend);
    }
    match std::env::var("ARKHE_JULES_JOURNAL_BACKEND") {
        Ok(raw) => JournalBackend::from_str(&raw, true).map_err(|_| {
            anyhow::anyhow!(
                "valor inválido para ARKHE_JULES_JOURNAL_BACKEND: '{raw}' (use 'sqlite' ou 'file')"
            )
        }),
        Err(_) => Ok(JournalBackend::Sqlite),
    }
}

fn resolve_shutdown_timeout(cli_secs: Option<u64>) -> Result<Duration> {
    let secs = match cli_secs {
        Some(v) => v,
        None => match std::env::var("ARKHE_JULES_SHUTDOWN_TIMEOUT_SECS") {
            Ok(raw) => raw.parse::<u64>().with_context(|| {
                format!("valor inválido para ARKHE_JULES_SHUTDOWN_TIMEOUT_SECS: '{raw}'")
            })?,
            Err(_) => DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        },
    };
    Ok(Duration::from_secs(secs))
}

fn parse_pinned_root_key(hex_str: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_str).context("root_pubkey_hex inválido")?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!("root_pubkey_hex deve ter 32 bytes (recebido {})", v.len())
    })?;
    VerifyingKey::from_bytes(&arr).context("chave pública Ed25519 raiz inválida")
}

#[tokio::main]
async fn main() -> Result<()> {
    let telemetry =
        arkhe_jules_daemon::telemetry::init("arkhe-jules-daemon", "info,arkhe_jules_daemon=info")
            .await
            .map_err(anyhow::Error::msg)?;

    let cli = DaemonCli::parse();
    let socket = cli
        .socket
        .or_else(|| std::env::var("ARKHE_JULES_SOCKET").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_SOCKET_PATH));
    if cli.check_health {
        match check_daemon_health(&socket).await {
            Ok(DaemonResponse::Health(health)) if health.ready => {
                println!(
                    "{}",
                    serde_json::json!({
                        "ready": true,
                        "service": "arkhe-jules-daemon",
                        "shutting_down": health.shutting_down,
                        "journal_mode": health.journal_mode,
                        "trust_root_digest": health.trust_root_digest.to_string(),
                        "active_requests": health.active_requests,
                        "pending_reconciliation_count": health.pending_reconciliation_count,
                    })
                );
                return Ok(());
            }
            Ok(DaemonResponse::Health(health)) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "arkhe-jules-daemon",
                        "shutting_down": health.shutting_down,
                        "journal_mode": health.journal_mode,
                        "trust_root_digest": health.trust_root_digest.to_string(),
                        "active_requests": health.active_requests,
                        "pending_reconciliation_count": health.pending_reconciliation_count,
                    })
                );
                std::process::exit(1);
            }
            Ok(other) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "arkhe-jules-daemon",
                        "error": format!("unexpected_response:{other:?}"),
                    })
                );
                std::process::exit(1);
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ready": false,
                        "service": "arkhe-jules-daemon",
                        "error": err.to_string(),
                    })
                );
                std::process::exit(1);
            }
        }
    }
    let journal_backend = resolve_journal_backend(cli.journal_backend)?;
    let journal_path = cli
        .journal_path
        .or_else(|| {
            std::env::var("ARKHE_JULES_JOURNAL_PATH")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| journal_backend.default_journal_path());
    let shutdown_timeout = resolve_shutdown_timeout(cli.shutdown_timeout_secs)?;
    let trust_root_manifest_path =
        require_path_or_env(cli.trust_root_manifest, "ARKHE_TRUST_ROOT_MANIFEST")?;
    let root_pubkey_hex = require_arg_or_env(cli.root_pubkey_hex, "ARKHE_TRUST_ROOT_PUBKEY")?;
    let kms_endpoint = require_arg_or_env(cli.kms_endpoint, "ARKHE_KMS_ENDPOINT")?;
    let kms_key_version = require_arg_or_env(cli.kms_key_version, "ARKHE_KMS_KEY_VERSION")?;
    let kms_bearer_token = cli
        .kms_bearer_token
        .or_else(|| std::env::var("ARKHE_KMS_BEARER_TOKEN").ok());

    let pinned_root_key = parse_pinned_root_key(&root_pubkey_hex)?;

    let manifest_json = std::fs::read_to_string(&trust_root_manifest_path).with_context(|| {
        format!(
            "falha ao ler manifesto de trust root em {}",
            trust_root_manifest_path.display()
        )
    })?;
    let manifest = TrustRootManifest::from_json_str(&manifest_json)
        .context("falha ao interpretar manifesto de trust root")?;

    let safety_sidecar_socket =
        require_path_or_env(cli.safety_sidecar_socket, "ARKHE_SAFETY_SIDECAR_SOCKET")?;
    let safety_sidecar_timeout = cli
        .safety_sidecar_timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_SIDECAR_TIMEOUT);
    let safety_plane = Arc::new(UnixSafetyPlaneClient::new(
        safety_sidecar_socket,
        safety_sidecar_timeout,
    ));

    let verifier_key_hex = require_arg_or_env(
        cli.verifier_signing_key_hex,
        "ARKHE_VERIFIER_SIGNING_KEY_HEX",
    )?;
    let verifier_key_bytes: [u8; 32] = hex::decode(verifier_key_hex.trim())
        .context("verifier_signing_key_hex inválido")?
        .try_into()
        .map_err(|v: Vec<u8>| {
            anyhow::anyhow!(
                "verifier_signing_key_hex deve ter 32 bytes (recebido {})",
                v.len()
            )
        })?;
    let verifier_config = SandboxVerifierConfig {
        signer_key_id: cli.verifier_key_id,
        ..SandboxVerifierConfig::default()
    };
    let diff_verifier = Arc::new(SandboxVerificationRunner::new(
        verifier_config,
        SigningKey::from_bytes(&verifier_key_bytes),
    ));

    let api_key = std::env::var("JULES_API_KEY")
        .context("variável de ambiente JULES_API_KEY obrigatória no daemon")?;
    let journal = Arc::new(
        DaemonJournal::open_with_backend(&journal_path, journal_backend).with_context(|| {
            format!(
                "falha ao abrir journal ({journal_backend:?}) em {}",
                journal_path.display()
            )
        })?,
    );
    let kms_signer = Arc::new(HttpKmsSigner::new(
        kms_endpoint,
        kms_key_version,
        kms_bearer_token,
    )?);
    let executor = Arc::new(JulesSessionExecutor::new(api_key));

    let policy_digest = ContentHash::hash(b"v1");
    let mut service = DaemonService::try_new(
        &manifest,
        &pinned_root_key,
        policy_digest,
        journal,
        kms_signer,
        safety_plane,
        diff_verifier,
        executor,
    )
    .await
    .context("inicialização fail-closed do arkhe-jules-daemon falhou")?;

    if cli.auto_accept {
        service = service.with_review_policy(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
    }
    let service = Arc::new(service);

    let auth = if cli.allowed_peer_uids.is_empty() {
        Arc::new(PeerAuthPolicy::current_process_uid()?)
    } else {
        Arc::new(PeerAuthPolicy::from_uids(cli.allowed_peer_uids))
    };

    let listener = bind_restricted_unix_listener(&socket)?;
    tracing::info!(
        socket = %socket.display(),
        journal_path = %journal_path.display(),
        journal_mode = %service.journal_mode(),
        trust_root_digest = %service.trust_root_digest(),
        shutdown_timeout_secs = shutdown_timeout.as_secs(),
        "arkhe-jules-daemon pronto para receber conexões IPC autenticadas"
    );

    let result =
        run_unix_server_with_shutdown(listener, service, auth, shutdown_signal(), shutdown_timeout)
            .await;
    arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_sqlite_journal_db_and_30s_shutdown_timeout() {
        let cli = DaemonCli::try_parse_from(["arkhe-jules-daemon"]).unwrap();
        assert_eq!(cli.journal_backend, None);
        assert_eq!(cli.journal_path, None);
        assert_eq!(cli.shutdown_timeout_secs, None);
        assert_eq!(
            JournalBackend::Sqlite.default_journal_path(),
            PathBuf::from("/var/lib/arkhe-jules/journal.db")
        );
        assert_eq!(
            JournalBackend::File.default_journal_path(),
            PathBuf::from("/var/lib/arkhe-jules/journal.json")
        );
    }

    #[test]
    fn cli_accepts_explicit_journal_backend_and_shutdown_timeout() {
        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--journal-backend",
            "file",
            "--journal-path",
            "/tmp/custom.json",
            "--shutdown-timeout-secs",
            "15",
        ])
        .unwrap();
        assert_eq!(cli.journal_backend, Some(JournalBackend::File));
        assert_eq!(cli.journal_path, Some(PathBuf::from("/tmp/custom.json")));
        assert_eq!(cli.shutdown_timeout_secs, Some(15));
    }
}
