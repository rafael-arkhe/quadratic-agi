use anyhow::{Context, Result};
use arkhe_jules_core::{ContentHash, LoopbackMetricsBind, ARKHE_SAFETY_SIDECAR_METRICS_BIND_ENV};
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    bind_loopback_metrics_listener, bind_sidecar_unix_listener, init_sidecar_telemetry,
    resolve_sidecar_lease_verifier, run_sidecar_unix_server_with_peer_auth, serve_loopback_metrics,
    PeerAuthPolicy, SafetyPlaneSidecar, SharedMemoryRevocationBus, DEFAULT_CLEARANCE_TTL_SECS,
    DEFAULT_SIDECAR_DRAIN_TIMEOUT, REVOCATION_TABLE_PATH_ENV,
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
    /// Caminho opcional do barramento `/dev/shm` para `LiveRevocationTable` O(1).
    #[arg(long)]
    revocation_table_path: Option<PathBuf>,
    /// Identificador da chave pública Ed25519 para validar `AuthorityToken` e `LiveRevocationTable`.
    #[arg(long)]
    authority_key_id: Option<String>,
    /// Chave pública Ed25519 (32 bytes hex) para validar `AuthorityToken` e `LiveRevocationTable`.
    #[arg(long)]
    authority_verifying_key_hex: Option<String>,
    /// Limiar de incerteza epistêmica em bps para emissão de `EpistemicHold`.
    #[arg(long)]
    uncertainty_threshold_bps: Option<u32>,
    /// Identificador criptográfico `workload_id` (32 bytes hex) derivado do binário/configuração.
    #[arg(long)]
    workload_id_hex: Option<String>,
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
    /// Endereço loopback opcional (127.0.0.1:<porta> ou [::1]:<porta>) para expor `/metrics` Prometheus
    /// (ou variável ARKHE_SAFETY_SIDECAR_METRICS_BIND). Endereços não-loopback são rejeitados fail-closed (CG-7).
    #[arg(long)]
    metrics_bind: Option<String>,
}

fn decode_32_hex(input: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(input.trim()).with_context(|| format!("{label} inválido"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{label} deve ter 32 bytes (recebido {})", v.len()))
}

#[derive(Debug)]
struct ResolvedAuthorityConfig {
    revocation_path: PathBuf,
    key_id: String,
    verifying_key: VerifyingKey,
}

fn resolve_authority_config(
    revocation_path: Option<PathBuf>,
    authority_vk_hex: Option<String>,
    authority_key_id: Option<String>,
) -> Result<Option<ResolvedAuthorityConfig>> {
    let authority_vk_hex = authority_vk_hex.filter(|s| !s.trim().is_empty());
    match (revocation_path, authority_vk_hex) {
        (Some(_), None) => {
            anyhow::bail!(
                "--authority-verifying-key-hex ou ARKHE_AUTHORITY_VERIFYING_KEY_HEX é obrigatório quando --revocation-table-path ou {REVOCATION_TABLE_PATH_ENV} está configurado (fail-closed)"
            );
        }
        (None, Some(_)) => {
            anyhow::bail!(
                "--revocation-table-path ou {REVOCATION_TABLE_PATH_ENV} é obrigatório quando --authority-verifying-key-hex ou ARKHE_AUTHORITY_VERIFYING_KEY_HEX está configurado (fail-closed)"
            );
        }
        (None, None) => Ok(None),
        (Some(revocation_path), Some(auth_vk_hex)) => {
            let key_id = authority_key_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "authority-signer-v1".to_string());
            let auth_vk_bytes = decode_32_hex(&auth_vk_hex, "authority_verifying_key_hex")?;
            let verifying_key = VerifyingKey::from_bytes(&auth_vk_bytes).map_err(|e| {
                anyhow::anyhow!("chave pública Ed25519 de autoridade inválida: {e}")
            })?;
            Ok(Some(ResolvedAuthorityConfig {
                revocation_path,
                key_id,
                verifying_key,
            }))
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = SidecarCli::parse();
    let metrics_bind = LoopbackMetricsBind::resolve(
        cli.metrics_bind.as_deref(),
        ARKHE_SAFETY_SIDECAR_METRICS_BIND_ENV,
    )
    .map_err(anyhow::Error::from)?;

    let telemetry = init_sidecar_telemetry().await.map_err(anyhow::Error::msg)?;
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
    let revocation_path = cli.revocation_table_path.or_else(|| {
        std::env::var(REVOCATION_TABLE_PATH_ENV)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });
    let authority_vk_hex = cli
        .authority_verifying_key_hex
        .or_else(|| std::env::var("ARKHE_AUTHORITY_VERIFYING_KEY_HEX").ok())
        .filter(|s| !s.trim().is_empty());
    let authority_key_id = cli
        .authority_key_id
        .or_else(|| std::env::var("ARKHE_AUTHORITY_KEY_ID").ok())
        .filter(|s| !s.trim().is_empty());
    if let Some(cfg) =
        resolve_authority_config(revocation_path, authority_vk_hex, authority_key_id)?
    {
        sidecar = sidecar
            .with_revocation_bus(SharedMemoryRevocationBus::new(cfg.revocation_path))
            .with_authority_verifying_key(cfg.key_id, cfg.verifying_key);
    }
    if let Some(workload_hex) = cli
        .workload_id_hex
        .or_else(|| std::env::var("ARKHE_SAFETY_SIDECAR_WORKLOAD_ID_HEX").ok())
        .filter(|s| !s.trim().is_empty())
    {
        let workload_id = ContentHash(decode_32_hex(&workload_hex, "workload_id_hex")?);
        sidecar = sidecar.with_workload_id(workload_id)?;
    }
    if let Some(threshold_bps) = cli.uncertainty_threshold_bps {
        sidecar = sidecar.with_uncertainty_threshold_bps(threshold_bps);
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
    let shutdown = ShutdownToken::with_os_signals();

    let (metrics_bound_addr, metrics_task) = if let Some(bind) = metrics_bind {
        let metrics_listener = bind_loopback_metrics_listener(bind)
            .context("falha ao abrir listener loopback de métricas Prometheus do sidecar")?;
        let bound_addr = metrics_listener.local_addr()?;
        let metrics_sidecar = Arc::clone(&sidecar);
        let metrics_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            if let Err(err) = serve_loopback_metrics(
                metrics_listener,
                move || metrics_sidecar.render_prometheus_metrics(),
                metrics_shutdown.cancelled(),
            )
            .await
            {
                tracing::warn!(error = %err, "servidor loopback /metrics do sidecar encerrado com erro");
            }
        });
        (Some(bound_addr.to_string()), Some(task))
    } else {
        (None, None)
    };

    tracing::info!(
        socket = %cli.socket.display(),
        model_weights_hash = %sidecar.model_weights_hash(),
        workload_id = %sidecar.workload_id(),
        metrics_bind = metrics_bound_addr.as_deref().unwrap_or("disabled"),
        "arkhe-jules-safety-sidecar pronto em modo isolado sem rede"
    );

    let report = run_sidecar_unix_server_with_peer_auth(
        listener,
        sidecar,
        peer_auth,
        shutdown,
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
    )
    .await?;
    if let Some(task) = metrics_task {
        let _ = task.await;
    }
    tracing::info!(
        drained_cleanly = report.drained_cleanly,
        aborted_tasks = report.aborted_tasks,
        "arkhe-jules-safety-sidecar encerrado graciosamente"
    );
    telemetry.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_revocation_table_path_without_authority_verifying_key() {
        let err = resolve_authority_config(
            Some(PathBuf::from("/dev/shm/arkhe-live-revocation-table.json")),
            None,
            None,
        )
        .expect_err("configurar --revocation-table-path sem --authority-verifying-key-hex deve falhar fechado no startup");
        assert!(
            err.to_string().contains("authority-verifying-key-hex")
                || err
                    .to_string()
                    .contains("ARKHE_AUTHORITY_VERIFYING_KEY_HEX"),
            "mensagem de erro inesperada: {err}"
        );
    }
}
