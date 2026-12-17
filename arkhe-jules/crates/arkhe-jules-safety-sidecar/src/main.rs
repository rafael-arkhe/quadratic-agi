use anyhow::{Context, Result};
use arkhe_jules_core::ContentHash;
use arkhe_jules_safety_sidecar::{
    bind_sidecar_unix_listener, run_sidecar_unix_server_with_shutdown, PeerAuthPolicy,
    SafetyEpochLeaseVerifier, SafetyPlaneSidecar, SemanticScorer, SharedMemoryLeaseBus,
    TieredSemanticScorer, DEFAULT_CLEARANCE_TTL_SECS, DEFAULT_SIDECAR_DRAIN_TIMEOUT,
};
use arkhe_supervisor::ShutdownToken;
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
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
    /// Caminho opcional para arquivo somente leitura de pesos de política Tier 1.
    #[arg(long)]
    weights_path: Option<PathBuf>,
    /// Caminho opcional para artefato ONNX quantizado somente leitura do Tier 2.
    #[arg(long)]
    onnx_model_path: Option<PathBuf>,
    /// Hash BLAKE3 composto esperado (32 bytes em hex) vinculando Tier 1 e Tier 2 ONNX.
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

    let scorer = match (
        cli.weights_path,
        cli.onnx_model_path,
        cli.expected_weights_hash,
    ) {
        (Some(weights_path), Some(onnx_path), Some(hash_hex)) => {
            let expected = ContentHash(decode_32_hex(&hash_hex, "expected_weights_hash")?);
            TieredSemanticScorer::load_from_readonly_files(&weights_path, &onnx_path, expected)?
        }
        (None, None, Some(hash_hex)) => {
            let expected = ContentHash(decode_32_hex(&hash_hex, "expected_weights_hash")?);
            let tiered = TieredSemanticScorer::load_default()?;
            if tiered.weights_hash() != expected {
                anyhow::bail!(
                    "hash composto dos artefatos padrão ({}) difere do hash fixado ({})",
                    tiered.weights_hash(),
                    expected
                );
            }
            tiered
        }
        (Some(_), None, _) | (None, Some(_), _) => {
            anyhow::bail!(
                "--weights-path e --onnx-model-path devem ser informados juntos com --expected-weights-hash"
            );
        }
        (Some(_), Some(_), None) => {
            anyhow::bail!(
                "--expected-weights-hash é obrigatório ao carregar --weights-path e --onnx-model-path"
            );
        }
        (None, None, None) => TieredSemanticScorer::load_default()?,
    };

    let safety_daemon_socket = cli.safety_daemon_socket.or_else(|| {
        std::env::var("ARKHE_SAFETY_DAEMON_SOCKET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let mut sidecar = SafetyPlaneSidecar::with_scorer(
        cli.key_id,
        signing_key,
        Arc::new(scorer),
        cli.clearance_ttl_secs,
    );
    if let Some(daemon_socket) = safety_daemon_socket {
        sidecar = sidecar.with_safety_daemon_socket(
            daemon_socket,
            arkhe_jules_safety_sidecar::DEFAULT_SIDECAR_TIMEOUT,
        );
    }
    let lease_path = cli
        .lease_path
        .or_else(|| {
            std::env::var("ARKHE_SAFETY_LEASE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .context(
            "--lease-path ou ARKHE_SAFETY_LEASE_PATH obrigatório para inicialização fail-closed",
        )?;
    let vk_hex = cli
        .lease_verifying_key_hex
        .or_else(|| std::env::var("ARKHE_SAFETY_LEASE_VERIFYING_KEY_HEX").ok())
        .filter(|s| !s.trim().is_empty())
        .context(
            "--lease-verifying-key-hex ou ARKHE_SAFETY_LEASE_VERIFYING_KEY_HEX obrigatório para inicialização fail-closed",
        )?;
    let lease_key_id = cli
        .lease_key_id
        .or_else(|| std::env::var("ARKHE_LEASE_KEY_ID").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lease-signer-v1".to_string());
    let vk_bytes = decode_32_hex(&vk_hex, "lease_verifying_key_hex")?;
    let vk = VerifyingKey::from_bytes(&vk_bytes)
        .map_err(|e| anyhow::anyhow!("chave pública Ed25519 de lease inválida: {e}"))?;
    let verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key(lease_key_id, vk)
            .with_bus(SharedMemoryLeaseBus::new(lease_path)),
    );
    let sidecar = Arc::new(sidecar.with_lease_verifier(verifier));

    let auth = if cli.allowed_peer_uids.is_empty() {
        Arc::new(PeerAuthPolicy::current_process_uid()?)
    } else {
        Arc::new(PeerAuthPolicy::from_uids(cli.allowed_peer_uids))
    };

    let listener = bind_sidecar_unix_listener(&cli.socket)?;
    tracing::info!(
        socket = %cli.socket.display(),
        model_weights_hash = %sidecar.model_weights_hash(),
        "arkhe-jules-safety-sidecar pronto em modo isolado sem rede"
    );

    let report = run_sidecar_unix_server_with_shutdown(
        listener,
        sidecar,
        auth,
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
