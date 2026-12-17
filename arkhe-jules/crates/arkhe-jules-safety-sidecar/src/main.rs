use anyhow::{Context, Result};
use arkhe_jules_core::ContentHash;
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    bind_sidecar_unix_listener, resolve_sidecar_lease_verifier,
    run_sidecar_unix_server_with_peer_auth, PeerAuthPolicy, SafetyPlaneSidecar,
    DEFAULT_CLEARANCE_TTL_SECS, DEFAULT_SIDECAR_DRAIN_TIMEOUT,
};
use arkhe_supervisor::ShutdownToken;
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "arkhe-jules-safety-sidecar",
    version,
    about = "Sidecar isolado de plano de segurança semântico sem acesso à rede (CG-7)"
)]
struct SidecarCli {
    /// Caminho do socket Unix restrito (0600) para IPC local com o daemon.
    #[arg(long)]
    socket: PathBuf,
    /// Identificador da chave registrada no TrustRootManifest com papel SafetyPlane.
    #[arg(long, default_value = "safety-plane-v1")]
    key_id: String,
    /// Chave privada Ed25519 (32 bytes em hex) ou variável ARKHE_SAFETY_SIDECAR_KEY_HEX.
    #[arg(long)]
    signing_key_hex: Option<String>,
    /// Caminho opcional para arquivo somente leitura de pesos do classificador.
    #[arg(long)]
    weights_path: Option<PathBuf>,
    /// Hash BLAKE3 esperado (32 bytes em hex) dos pesos do classificador.
    #[arg(long)]
    expected_weights_hash: Option<String>,
    /// Tempo de vida em segundos dos tokens SafetyClearance emitidos.
    #[arg(long, default_value_t = DEFAULT_CLEARANCE_TTL_SECS)]
    clearance_ttl_secs: i64,
    /// Socket Unix opcional do arkhe-safety-daemon canônico para acoplamento fail-closed de E-stop
    /// (ou variável ARKHE_SAFETY_DAEMON_SOCKET).
    #[arg(long)]
    safety_daemon_socket: Option<PathBuf>,
    /// Caminho do barramento local em memória compartilhada para `SafetyEpochLease`.
    #[arg(long)]
    lease_path: Option<PathBuf>,
    /// Identificador da chave pública Ed25519 do distribuidor de concessões.
    #[arg(long)]
    lease_key_id: Option<String>,
    /// Chave pública Ed25519 (32 bytes hex) para verificar `SafetyEpochLease`.
    #[arg(long)]
    lease_verifying_key_hex: Option<String>,
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
}

fn decode_32_hex(input: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(input.trim()).with_context(|| format!("{label} inválido"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{label} deve ter 32 bytes (recebido {})", v.len()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = SidecarCli::parse();
    let key_hex = match cli.signing_key_hex {
        Some(h) => h,
        None => std::env::var("ARKHE_SAFETY_SIDECAR_KEY_HEX")
            .context("chave Ed25519 do sidecar obrigatória (--signing-key-hex ou ARKHE_SAFETY_SIDECAR_KEY_HEX)")?,
    };
    let signing_key = SigningKey::from_bytes(&decode_32_hex(&key_hex, "signing_key_hex")?);

    let classifier = match (cli.weights_path, cli.expected_weights_hash) {
        (Some(path), Some(hash_hex)) => {
            let expected = ContentHash(decode_32_hex(&hash_hex, "expected_weights_hash")?);
            PinnedSemanticClassifier::load_from_readonly_file(&path, expected)?
        }
        (None, Some(hash_hex)) => {
            let expected = ContentHash(decode_32_hex(&hash_hex, "expected_weights_hash")?);
            let cls = PinnedSemanticClassifier::load_default()?;
            if cls.weights_hash() != expected {
                anyhow::bail!(
                    "hash dos pesos padrão ({}) difere do hash fixado ({})",
                    cls.weights_hash(),
                    expected
                );
            }
            cls
        }
        (Some(_), None) => {
            anyhow::bail!("--expected-weights-hash é obrigatório ao carregar --weights-path");
        }
        (None, None) => PinnedSemanticClassifier::load_default()?,
    };

    let safety_daemon_socket = cli.safety_daemon_socket.or_else(|| {
        std::env::var("ARKHE_SAFETY_DAEMON_SOCKET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let verifier = resolve_sidecar_lease_verifier(
        cli.lease_path,
        cli.lease_verifying_key_hex,
        cli.lease_key_id,
    )?;
    let mut sidecar = SafetyPlaneSidecar::new(
        cli.key_id,
        signing_key,
        classifier,
        cli.clearance_ttl_secs,
        verifier,
    );
    if let Some(daemon_socket) = safety_daemon_socket {
        sidecar = sidecar.with_safety_daemon_socket(
            daemon_socket,
            arkhe_jules_safety_sidecar::DEFAULT_SIDECAR_TIMEOUT,
        );
    }
    let sidecar = Arc::new(sidecar);

    let peer_auth = if cli.allowed_peer_uids.is_empty() {
        Arc::new(
            PeerAuthPolicy::current_process_uid()
                .context("falha ao determinar UID do processo atual para SO_PEERCRED")?,
        )
    } else {
        Arc::new(PeerAuthPolicy::from_uids(cli.allowed_peer_uids))
    };

    let listener = bind_sidecar_unix_listener(&cli.socket)?;
    tracing::info!(
        socket = %cli.socket.display(),
        model_weights_hash = %sidecar.model_weights_hash(),
        "arkhe-jules-safety-sidecar pronto em modo isolado sem rede"
    );

    let report = run_sidecar_unix_server_with_peer_auth(
        listener,
        sidecar,
        peer_auth,
        ShutdownToken::with_os_signals(),
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
    )
    .await?;
    tracing::info!(
        drained_cleanly = report.drained_cleanly,
        aborted_tasks = report.aborted_tasks,
        "arkhe-jules-safety-sidecar encerrado graciosamente"
    );
    Ok(())
}
