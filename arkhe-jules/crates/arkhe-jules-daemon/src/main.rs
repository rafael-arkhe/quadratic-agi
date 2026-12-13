use anyhow::{Context, Result};
use arkhe_jules_core::{ContentHash, DEFAULT_DAEMON_SOCKET_PATH};
use arkhe_jules_daemon::{
    bind_restricted_unix_listener, run_unix_server_with_shutdown, shutdown_signal, DaemonService,
    HttpKmsSigner, JulesSessionExecutor, PeerAuthPolicy, ServerConfig, DEFAULT_SHUTDOWN_TIMEOUT,
};
use arkhe_jules_journal::SqliteJournal;
use arkhe_jules_kernel::TrustRootManifest;
use arkhe_jules_router::ReviewPolicy;
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_SQLITE_JOURNAL_PATH: &str = "/var/lib/arkhe-jules/journal.db";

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
    /// Caminho do banco SQLite durável de journal de operações.
    #[arg(long)]
    journal_path: Option<PathBuf>,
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
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
    /// Tempo limite (em segundos) para drenar tarefas ativas ao receber SIGTERM/SIGINT.
    #[arg(long)]
    shutdown_timeout_secs: Option<u64>,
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

fn parse_pinned_root_key(hex_str: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_str).context("root_pubkey_hex inválido")?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!("root_pubkey_hex deve ter 32 bytes (recebido {})", v.len())
    })?;
    VerifyingKey::from_bytes(&arr).context("chave pública Ed25519 raiz inválida")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = DaemonCli::parse();
    let socket = cli
        .socket
        .or_else(|| std::env::var("ARKHE_JULES_SOCKET").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_SOCKET_PATH));
    let journal_path = cli
        .journal_path
        .or_else(|| {
            std::env::var("ARKHE_JULES_JOURNAL_PATH")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SQLITE_JOURNAL_PATH));
    let shutdown_timeout = cli
        .shutdown_timeout_secs
        .or_else(|| {
            std::env::var("ARKHE_SHUTDOWN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT);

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

    let api_key = std::env::var("JULES_API_KEY")
        .context("variável de ambiente JULES_API_KEY obrigatória no daemon")?;
    let journal = Arc::new(SqliteJournal::open(&journal_path)?);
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
        journal = %journal_path.display(),
        trust_root_digest = %service.trust_root_digest(),
        shutdown_timeout_secs = shutdown_timeout.as_secs(),
        "arkhe-jules-daemon pronto para receber conexões IPC autenticadas"
    );

    let config = ServerConfig {
        socket_path: Some(socket),
        shutdown_timeout,
        ..ServerConfig::default()
    };
    run_unix_server_with_shutdown(listener, service, auth, config, shutdown_signal()).await?;
    Ok(())
}
