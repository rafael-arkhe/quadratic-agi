#![deny(unused_must_use)]

use anyhow::{Context, Result};
use arkhe_jules_core::{
    ContentHash, DaemonResponse, LoopbackMetricsBind, ARKHE_JULES_METRICS_BIND_ENV,
    DEFAULT_DAEMON_SOCKET_PATH,
};
use arkhe_jules_daemon::{
    bind_restricted_unix_listener, build_shadow_evaluator_from_config, check_daemon_health,
    run_unix_server_with_shutdown, shutdown_signal, AsyncSqliteJournal, DaemonService,
    HttpKmsSigner, JulesSessionExecutor, KmsTlsConfig, L10QuarantineGuard, PeerAuthPolicy,
    ShadowBackendCliConfig, UnixSafetyPlaneClient, DEFAULT_SAFETY_PLANE_TIMEOUT,
    DEFAULT_SHUTDOWN_TIMEOUT_SECS,
};
use arkhe_jules_kernel::TrustRootManifest;
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::{bind_loopback_metrics_listener, serve_loopback_metrics};
use arkhe_jules_verifier::{
    SandboxVerificationRunner, SandboxVerifierConfig, MAX_VERIFIER_CONFIG_BYTES,
};
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::Read;
use std::path::{Path, PathBuf};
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
    /// Verifica a prontidão do daemon em execução via IPC e encerra com código 0 (pronto) ou 1.
    #[arg(long, default_value_t = false)]
    check_health: bool,
    /// Caminho do banco SQLite (modo WAL) do journal durável de operações.
    #[arg(long)]
    journal_path: Option<PathBuf>,
    /// Caminho opcional de um arquivo `journal.json` legado para importação atômica na inicialização.
    #[arg(long)]
    legacy_journal_path: Option<PathBuf>,
    /// Tempo máximo em segundos para drenar conexões IPC ativas durante o encerramento gracioso.
    #[arg(long)]
    shutdown_timeout_secs: Option<u64>,
    /// Caminho para o manifesto de trust root assinado e versionado.
    #[arg(long)]
    trust_root_manifest: Option<PathBuf>,
    /// Chave pública Ed25519 raiz (32 bytes em hex) fixada no host para verificar o manifesto de trust root.
    #[arg(long)]
    root_pubkey_hex: Option<String>,
    /// Endpoint HTTPS/mTLS do serviço externo de KMS/HSM para assinatura de registros do worker.
    #[arg(long)]
    kms_endpoint: Option<String>,
    /// Identificador da versão da chave no KMS/HSM.
    #[arg(long)]
    kms_key_version: Option<String>,
    /// Token bearer opcional para autenticação junto ao KMS/HSM.
    #[arg(long)]
    kms_bearer_token: Option<String>,
    /// Caminho opcional do certificado CA PEM fixado para o servidor KMS.
    #[arg(long)]
    kms_ca_cert: Option<PathBuf>,
    /// Caminho opcional do certificado cliente PEM para autenticação mTLS junto ao KMS.
    #[arg(long)]
    kms_client_cert: Option<PathBuf>,
    /// Caminho opcional da chave privada cliente PEM para autenticação mTLS junto ao KMS.
    #[arg(long)]
    kms_client_key: Option<PathBuf>,
    /// Caminho do socket Unix do plano de segurança independente fora de processo.
    #[arg(long)]
    safety_plane_socket: Option<PathBuf>,
    /// Timeout em milissegundos para chamadas IPC ao plano de segurança independente.
    #[arg(long)]
    safety_plane_timeout_ms: Option<u64>,
    /// `workload_id` SHA/BLAKE3 esperado (64 chars hex / 32 bytes) do sidecar de segurança (`ARKHE_SAFETY_PLANE_WORKLOAD_ID`).
    #[arg(long)]
    safety_plane_workload_id: Option<String>,
    /// Caminho do arquivo JSON de configuração do verificador em sandbox (`SandboxVerifierConfig`).
    #[arg(long)]
    verifier_config: Option<PathBuf>,
    /// Caminho do arquivo com a chave privada Ed25519 (32 bytes) do verificador em sandbox.
    #[arg(long)]
    verifier_signing_key_path: Option<PathBuf>,
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
    /// Permite autoaceitação quando a política e todos os testes aprovarem.
    #[arg(long, default_value_t = false)]
    auto_accept: bool,
    /// Caminho opcional do log NDJSON durável de auditoria correlacionada L10 (`ARKHE_CORRELATED_AUDIT_PATH`).
    #[arg(long)]
    l10_correlated_audit_path: Option<PathBuf>,
    /// Chaves públicas Ed25519 (CSV hex) autorizadas a emitir `NetworkQuarantineOrder` L10 (`ARKHE_TRUSTED_QUARANTINE_KEYS_HEX`).
    #[arg(long)]
    l10_trusted_quarantine_keys_hex: Option<String>,
    /// Chave privada Ed25519 (hex) usada pelo daemon para assinar `QuarantineAck` e `CorrelatedAuditRecord` (`ARKHE_L10_SIGNING_KEY_HEX`).
    #[arg(long)]
    l10_signing_key_hex: Option<String>,
    /// Backend de avaliação sombra pré-execução (`in_process` ou `kvm`, env `ARKHE_SHADOW_BACKEND`).
    #[arg(long)]
    shadow_backend: Option<String>,
    /// Caminho explícito para o script `vm-boot.py` no modo KVM sombra (`ARKHE_SHADOW_VM_BOOT_SCRIPT`).
    #[arg(long)]
    shadow_vm_boot_script: Option<PathBuf>,
    /// Caminho para o disco base qcow2 somente-leitura no modo KVM sombra (`ARKHE_SHADOW_BASE_DISK`).
    #[arg(long)]
    shadow_base_disk: Option<PathBuf>,
    /// Timeout em segundos para avaliação sombra KVM (`ARKHE_SHADOW_TIMEOUT_SECS`).
    #[arg(long)]
    shadow_timeout_secs: Option<u64>,
    /// Endereço loopback opcional (127.0.0.1:<porta> ou [::1]:<porta>) para expor `/metrics` Prometheus
    /// (ou variável `ARKHE_JULES_METRICS_BIND`). Endereços não-loopback são rejeitados fail-closed (CG-7).
    #[arg(long)]
    metrics_bind: Option<String>,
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

fn optional_path_or_env(arg: Option<PathBuf>, env_var: &str) -> Option<PathBuf> {
    arg.or_else(|| std::env::var(env_var).ok().map(PathBuf::from))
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

fn parse_workload_id_hex(raw: &str) -> Result<ContentHash> {
    let trimmed = raw.trim();
    let hex_body = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = hex::decode(hex_body).with_context(|| {
        format!("FAIL_CLOSED: safety_plane_workload_id hex inválido: '{trimmed}'")
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!(
            "FAIL_CLOSED: safety_plane_workload_id deve ter 32 bytes (recebido {})",
            v.len()
        )
    })?;
    let hash = ContentHash(arr);
    if hash == ContentHash::ZERO {
        anyhow::bail!("FAIL_CLOSED: safety_plane_workload_id não pode ser ContentHash::ZERO");
    }
    Ok(hash)
}

fn resolve_pinned_workload_id(
    cli_arg: Option<String>,
    manifest: &TrustRootManifest,
) -> Result<ContentHash> {
    let manifest_wid = manifest.require_pinned_workload_id().map_err(|err| {
        anyhow::anyhow!("FAIL_CLOSED: manifesto de trust root sem pinned_workload_id válido: {err}")
    })?;
    let explicit = cli_arg
        .or_else(|| std::env::var("ARKHE_SAFETY_PLANE_WORKLOAD_ID").ok())
        .filter(|s| !s.trim().is_empty());
    if let Some(raw) = explicit {
        let parsed = parse_workload_id_hex(&raw)?;
        if parsed != manifest_wid {
            anyhow::bail!(
                "FAIL_CLOSED: safety_plane_workload_id informado ({parsed}) diverge do pinned_workload_id do manifesto ({manifest_wid})"
            );
        }
    }
    Ok(manifest_wid)
}

fn load_verifier_config(path: &Path) -> Result<SandboxVerifierConfig> {
    let file = std::fs::File::open(path).with_context(|| {
        format!(
            "falha ao abrir configuração do verificador em sandbox em {}",
            path.display()
        )
    })?;
    let mut raw = Vec::new();
    file.take((MAX_VERIFIER_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .with_context(|| {
            format!(
                "falha ao ler configuração do verificador em sandbox em {}",
                path.display()
            )
        })?;
    if raw.len() > MAX_VERIFIER_CONFIG_BYTES {
        anyhow::bail!(
            "FAIL_CLOSED: arquivo de configuração do verificador em {} excede o limite de {} bytes",
            path.display(),
            MAX_VERIFIER_CONFIG_BYTES
        );
    }
    let config: SandboxVerifierConfig =
        arkhe_strict_json::from_slice_strict(&raw, arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH)
            .with_context(|| {
                format!(
            "FAIL_CLOSED: falha ao interpretar JSON estrito (F0.1) de SandboxVerifierConfig em {}",
            path.display()
        )
            })?;
    config.validate().map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: configuração do verificador em {} inválida: {err}",
            path.display()
        )
    })?;
    Ok(config)
}

fn load_verifier_signing_key(path: &Path) -> Result<SigningKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).with_context(|| {
            format!(
                "falha ao consultar metadados da chave do verificador em {}",
                path.display()
            )
        })?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "FAIL_CLOSED: chave privada do verificador em {} possui permissões inseguras ({mode:04o}); remova permissões de grupo e outros (ex.: chmod 600)",
                path.display()
            );
        }
    }
    let bytes = std::fs::read(path).with_context(|| {
        format!(
            "falha ao ler chave privada do verificador em {}",
            path.display()
        )
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!(
            "FAIL_CLOSED: chave de assinatura Ed25519 do verificador deve ter exatamente 32 bytes (recebido {})",
            v.len()
        )
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

fn resolve_legacy_journal_path(
    explicit: Option<PathBuf>,
    sqlite_journal_path: &Path,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path);
    }
    let sibling = sqlite_journal_path.with_file_name("journal.json");
    if sibling != sqlite_journal_path && sibling.exists() {
        Some(sibling)
    } else {
        None
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let telemetry =
        arkhe_jules_daemon::telemetry::init("arkhe-jules-daemon", "info,arkhe-jules-daemon=info")
            .await
            .map_err(anyhow::Error::msg)?;

    let cli = DaemonCli::parse();
    let metrics_bind =
        LoopbackMetricsBind::resolve(cli.metrics_bind.as_deref(), ARKHE_JULES_METRICS_BIND_ENV)
            .map_err(anyhow::Error::from)?;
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
                arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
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
                arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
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
                arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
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
                arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
                std::process::exit(1);
            }
        }
    }

    let journal_path = cli
        .journal_path
        .or_else(|| {
            std::env::var("ARKHE_JULES_JOURNAL_PATH")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SQLITE_JOURNAL_PATH));
    let explicit_legacy =
        optional_path_or_env(cli.legacy_journal_path, "ARKHE_JULES_LEGACY_JOURNAL_PATH");
    let shutdown_timeout = resolve_shutdown_timeout(cli.shutdown_timeout_secs)?;
    let trust_root_manifest_path =
        require_path_or_env(cli.trust_root_manifest, "ARKHE_TRUST_ROOT_MANIFEST")?;
    let root_pubkey_hex = require_arg_or_env(cli.root_pubkey_hex, "ARKHE_TRUST_ROOT_PUBKEY")?;
    let kms_endpoint = require_arg_or_env(cli.kms_endpoint, "ARKHE_KMS_ENDPOINT")?;
    let kms_key_version = require_arg_or_env(cli.kms_key_version, "ARKHE_KMS_KEY_VERSION")?;
    let kms_bearer_token = cli
        .kms_bearer_token
        .or_else(|| std::env::var("ARKHE_KMS_BEARER_TOKEN").ok());
    let kms_ca_cert = optional_path_or_env(cli.kms_ca_cert, "ARKHE_KMS_CA_CERT");
    let kms_client_cert = optional_path_or_env(cli.kms_client_cert, "ARKHE_KMS_CLIENT_CERT");
    let kms_client_key = optional_path_or_env(cli.kms_client_key, "ARKHE_KMS_CLIENT_KEY");
    let safety_plane_socket =
        require_path_or_env(cli.safety_plane_socket, "ARKHE_SAFETY_PLANE_SOCKET")?;
    let safety_plane_timeout = cli
        .safety_plane_timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_SAFETY_PLANE_TIMEOUT);
    let verifier_config_path = require_path_or_env(cli.verifier_config, "ARKHE_VERIFIER_CONFIG")?;
    let verifier_signing_key_path = require_path_or_env(
        cli.verifier_signing_key_path,
        "ARKHE_VERIFIER_SIGNING_KEY_PATH",
    )?;

    let verifier_config = load_verifier_config(&verifier_config_path)?;
    let verifier_signing_key = load_verifier_signing_key(&verifier_signing_key_path)?;

    let pinned_root_key = parse_pinned_root_key(&root_pubkey_hex)?;

    let manifest_json = std::fs::read_to_string(&trust_root_manifest_path).with_context(|| {
        format!(
            "falha ao ler manifesto de trust root em {}",
            trust_root_manifest_path.display()
        )
    })?;
    let manifest = TrustRootManifest::from_json_str(&manifest_json)
        .context("falha ao interpretar manifesto de trust root")?;
    let pinned_workload_id = resolve_pinned_workload_id(cli.safety_plane_workload_id, &manifest)?;

    let api_key = std::env::var("JULES_API_KEY")
        .context("variável de ambiente JULES_API_KEY obrigatória no daemon")?;

    let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).with_context(|| {
        format!(
            "falha ao abrir AsyncSqliteJournal em {}",
            journal_path.display()
        )
    })?);

    if let Some(legacy_path) = resolve_legacy_journal_path(explicit_legacy, &journal_path) {
        let report = journal
            .import_legacy_json_file(&legacy_path)
            .await
            .with_context(|| {
                format!(
                    "falha ao importar journal legado '{}'",
                    legacy_path.display()
                )
            })?;
        if let Some(backup) = report.backup_path {
            tracing::info!(
                legacy_path = %legacy_path.display(),
                backup_path = %backup.display(),
                imported = report.imported,
                skipped = report.skipped,
                "journal JSON legado migrado atomicamente para SqliteJournal"
            );
        }
    }

    let kms_tls = KmsTlsConfig::from_files(
        kms_ca_cert.as_deref(),
        kms_client_cert.as_deref(),
        kms_client_key.as_deref(),
    )
    .context("falha ao carregar configuração TLS/mTLS do KMS")?;
    let kms_signer = Arc::new(HttpKmsSigner::new_with_tls(
        kms_endpoint,
        kms_key_version,
        kms_bearer_token,
        kms_tls,
    )?);
    let executor = Arc::new(JulesSessionExecutor::new(api_key));
    let safety_plane = Arc::new(
        UnixSafetyPlaneClient::new(safety_plane_socket, safety_plane_timeout)
            .with_expected_workload_id(pinned_workload_id)
            .context("falha ao fixar expected_workload_id no UnixSafetyPlaneClient")?,
    );

    let shadow_evaluator = build_shadow_evaluator_from_config(&ShadowBackendCliConfig {
        backend: cli.shadow_backend,
        vm_boot_script: cli.shadow_vm_boot_script,
        base_disk: cli.shadow_base_disk,
        timeout_secs: cli.shadow_timeout_secs,
    })
    .context("inicialização fail-closed do backend sombra L8 falhou")?;

    let policy_digest = ContentHash::hash(b"v1");
    let mut service = DaemonService::try_new(
        &manifest,
        &pinned_root_key,
        policy_digest,
        journal,
        kms_signer,
        executor,
        Some(safety_plane),
    )
    .await
    .context("inicialização fail-closed do arkhe-jules-daemon falhou")?;
    service = service.with_shadow_evaluator(shadow_evaluator);

    service
        .validate_verifier_key(
            &verifier_config.signer_key_id,
            &verifier_signing_key.verifying_key(),
        )
        .context("validação fail-closed da chave do verificador no trust root falhou")?;
    let verifier_runner = SandboxVerificationRunner::try_new(verifier_config, verifier_signing_key)
        .map_err(|err| {
            anyhow::anyhow!("FAIL_CLOSED: falha ao inicializar SandboxVerificationRunner: {err}")
        })?;
    service = service.with_diff_verifier(Arc::new(verifier_runner));

    if cli.auto_accept {
        service = service.with_review_policy(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
    }
    if let Some(l10_guard) = L10QuarantineGuard::from_env(
        cli.l10_correlated_audit_path,
        cli.l10_trusted_quarantine_keys_hex,
        cli.l10_signing_key_hex,
    )
    .map_err(anyhow::Error::msg)?
    {
        service = service.with_l10_quarantine(l10_guard);
    }
    let service = Arc::new(service);

    let auth = if cli.allowed_peer_uids.is_empty() {
        Arc::new(PeerAuthPolicy::current_process_uid()?)
    } else {
        Arc::new(PeerAuthPolicy::from_uids(cli.allowed_peer_uids))
    };

    let listener = bind_restricted_unix_listener(&socket)?;
    let (metrics_shutdown_tx, metrics_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (metrics_bound_addr, metrics_task) = if let Some(bind) = metrics_bind {
        let metrics_listener = bind_loopback_metrics_listener(bind)
            .context("falha ao abrir listener loopback de métricas Prometheus do daemon")?;
        let bound_addr = metrics_listener.local_addr()?;
        let metrics_service = Arc::clone(&service);
        let task = tokio::spawn(async move {
            if let Err(err) = serve_loopback_metrics(
                metrics_listener,
                move || metrics_service.render_prometheus_metrics(),
                async move {
                    let _ = metrics_shutdown_rx.await;
                },
            )
            .await
            {
                tracing::warn!(error = %err, "servidor loopback /metrics do daemon encerrado com erro");
            }
        });
        (Some(bound_addr.to_string()), Some(task))
    } else {
        (None, None)
    };

    tracing::info!(
        socket = %socket.display(),
        journal_path = %journal_path.display(),
        journal_mode = %service.journal_mode(),
        trust_root_digest = %service.trust_root_digest(),
        shutdown_timeout_secs = shutdown_timeout.as_secs(),
        metrics_bind = metrics_bound_addr.as_deref().unwrap_or("disabled"),
        "arkhe-jules-daemon pronto para receber conexões IPC autenticadas"
    );

    let result =
        run_unix_server_with_shutdown(listener, service, auth, shutdown_signal(), shutdown_timeout)
            .await;
    let _ = metrics_shutdown_tx.send(());
    if let Some(task) = metrics_task {
        let _ = task.await;
    }
    arkhe_jules_daemon::telemetry::shutdown(telemetry).await;
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_sqlite_journal_and_30s_shutdown_timeout() {
        let cli = DaemonCli::try_parse_from(["arkhe-jules-daemon"]).unwrap();
        assert_eq!(cli.journal_path, None);
        assert_eq!(cli.legacy_journal_path, None);
        assert_eq!(cli.shutdown_timeout_secs, None);
        assert!(!cli.check_health);
    }

    #[test]
    fn cli_accepts_mtls_and_legacy_migration_flags() {
        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--journal-path",
            "/tmp/custom.db",
            "--legacy-journal-path",
            "/tmp/journal.json",
            "--kms-ca-cert",
            "/tmp/ca.pem",
            "--kms-client-cert",
            "/tmp/client.pem",
            "--kms-client-key",
            "/tmp/client.key",
            "--shutdown-timeout-secs",
            "15",
        ])
        .unwrap();
        assert_eq!(cli.journal_path, Some(PathBuf::from("/tmp/custom.db")));
        assert_eq!(
            cli.legacy_journal_path,
            Some(PathBuf::from("/tmp/journal.json"))
        );
        assert_eq!(cli.kms_ca_cert, Some(PathBuf::from("/tmp/ca.pem")));
        assert_eq!(cli.kms_client_cert, Some(PathBuf::from("/tmp/client.pem")));
        assert_eq!(cli.kms_client_key, Some(PathBuf::from("/tmp/client.key")));
        assert_eq!(cli.shutdown_timeout_secs, Some(15));
    }

    #[test]
    fn cli_accepts_verifier_config_and_signing_key_flags() {
        let default_cli = DaemonCli::try_parse_from(["arkhe-jules-daemon"]).unwrap();
        assert_eq!(default_cli.verifier_config, None);
        assert_eq!(default_cli.verifier_signing_key_path, None);

        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--verifier-config",
            "/etc/arkhe-jules/verifier.json",
            "--verifier-signing-key-path",
            "/etc/arkhe-jules/verifier.key",
        ])
        .unwrap();
        assert_eq!(
            cli.verifier_config,
            Some(PathBuf::from("/etc/arkhe-jules/verifier.json"))
        );
        assert_eq!(
            cli.verifier_signing_key_path,
            Some(PathBuf::from("/etc/arkhe-jules/verifier.key"))
        );
    }

    #[test]
    fn load_verifier_config_applies_defaults_and_fails_closed_on_empty_fields() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-verifier-cfg-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let valid_path = dir.join("valid.json");
        std::fs::write(
            &valid_path,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]]}"#,
        )
        .unwrap();
        let cfg = load_verifier_config(&valid_path).unwrap();
        assert_eq!(cfg.signer_key_id, "verifier-sandbox-v1");
        assert_eq!(
            cfg.command_timeout,
            arkhe_jules_verifier::DEFAULT_COMMAND_TIMEOUT
        );
        assert!(!cfg.disallowed_path_prefixes.is_empty());

        let empty_repos = dir.join("empty-repos.json");
        std::fs::write(
            &empty_repos,
            r#"{"repo_sources":{},"allowed_commands":[["cargo","test"]]}"#,
        )
        .unwrap();
        assert!(load_verifier_config(&empty_repos).is_err());

        let empty_cmds = dir.join("empty-cmds.json");
        std::fs::write(
            &empty_cmds,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[]}"#,
        )
        .unwrap();
        assert!(load_verifier_config(&empty_cmds).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_verifier_config_rejects_unknown_fields_zero_bounds_empty_disallowed_and_oversized_file()
    {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-verifier-cfg-hardening-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let unknown_field = dir.join("unknown-field.json");
        std::fs::write(
            &unknown_field,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"disallowed_paths":[".github/"]}"#,
        )
        .unwrap();
        assert!(
            load_verifier_config(&unknown_field).is_err(),
            "campo desconhecido deve ser rejeitado por deny_unknown_fields"
        );

        let empty_disallowed = dir.join("empty-disallowed.json");
        std::fs::write(
            &empty_disallowed,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"disallowed_path_prefixes":[]}"#,
        )
        .unwrap();
        let err = load_verifier_config(&empty_disallowed).unwrap_err();
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "disallowed_path_prefixes vazio deve falhar fechado: {err}"
        );

        let blank_disallowed = dir.join("blank-disallowed.json");
        std::fs::write(
            &blank_disallowed,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"disallowed_path_prefixes":[".git/","   "]}"#,
        )
        .unwrap();
        let err = load_verifier_config(&blank_disallowed).unwrap_err();
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "disallowed_path_prefixes com entrada em branco deve falhar fechado: {err}"
        );

        let zero_timeout = dir.join("zero-timeout.json");
        std::fs::write(
            &zero_timeout,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"command_timeout":{"secs":0,"nanos":0}}"#,
        )
        .unwrap();
        let err = load_verifier_config(&zero_timeout).unwrap_err();
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "command_timeout zero deve falhar fechado: {err}"
        );

        let zero_output = dir.join("zero-output.json");
        std::fs::write(
            &zero_output,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"max_command_output_bytes":0}"#,
        )
        .unwrap();
        let err = load_verifier_config(&zero_output).unwrap_err();
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "max_command_output_bytes zero deve falhar fechado: {err}"
        );

        let blank_signer = dir.join("blank-signer.json");
        std::fs::write(
            &blank_signer,
            r#"{"signer_key_id":"   ","repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]]}"#,
        )
        .unwrap();
        let err = load_verifier_config(&blank_signer).unwrap_err();
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "signer_key_id em branco deve falhar fechado: {err}"
        );

        let oversized = dir.join("oversized.json");
        let padding = " ".repeat(MAX_VERIFIER_CONFIG_BYTES + 1);
        std::fs::write(
            &oversized,
            format!(
                r#"{{"repo_sources":{{"owner/demo":"/tmp/demo"}},"allowed_commands":[["cargo","test"]]}}{padding}"#
            ),
        )
        .unwrap();
        let oversized_err = load_verifier_config(&oversized).unwrap_err();
        assert!(
            oversized_err.to_string().contains("FAIL_CLOSED"),
            "arquivo acima de MAX_VERIFIER_CONFIG_BYTES deve falhar fechado: {oversized_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_verifier_config_rejects_f01_duplicate_keys_nfc_collision_and_trailing_data() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-verifier-cfg-f01-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let duplicate_key = dir.join("dup-key.json");
        std::fs::write(
            &duplicate_key,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]],"allowed_commands":[["true"]]}"#,
        )
        .unwrap();
        let err = load_verifier_config(&duplicate_key)
            .expect_err("chave JSON duplicada deve falhar fechado sob F0.1");
        assert!(
            format!("{err:#}").contains("F0.1"),
            "erro deve mencionar F0.1: {err:#}"
        );

        let unicode_escape_dup = dir.join("unicode-escape-dup.json");
        std::fs::write(
            &unicode_escape_dup,
            r#"{"signer_key_id":"a","\u0073igner_key_id":"b","repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]]}"#,
        )
        .unwrap();
        assert!(
            load_verifier_config(&unicode_escape_dup).is_err(),
            "chave duplicada via escape \\uXXXX deve falhar fechado sob F0.1"
        );

        let nfc_collision = dir.join("nfc-collision.json");
        std::fs::write(
            &nfc_collision,
            "{\"repo_sources\":{\"caf\u{00e9}\":\"/tmp/a\",\"cafe\u{0301}\":\"/tmp/b\"},\"allowed_commands\":[[\"cargo\",\"test\"]]}",
        )
        .unwrap();
        assert!(
            load_verifier_config(&nfc_collision).is_err(),
            "colisão Unicode NFC em repo_sources deve falhar fechado sob F0.1"
        );

        let trailing_tokens = dir.join("trailing.json");
        std::fs::write(
            &trailing_tokens,
            r#"{"repo_sources":{"owner/demo":"/tmp/demo"},"allowed_commands":[["cargo","test"]]}{"extra":1}"#,
        )
        .unwrap();
        assert!(
            load_verifier_config(&trailing_tokens).is_err(),
            "tokens remanescentes após JSON raiz devem falhar fechado sob F0.1"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_verifier_signing_key_enforces_length_and_unix_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-verifier-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("verifier.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_verifier_signing_key(&key_path).unwrap_err();
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "permissões inseguras devem falhar fechado: {err}"
            );
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_verifier_signing_key(&key_path).is_err());
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = load_verifier_signing_key(&key_path).unwrap();
        assert_eq!(loaded.to_bytes(), [0x42u8; 32]);

        let short_path = dir.join("short.key");
        std::fs::write(&short_path, [0x42u8; 16]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_verifier_signing_key(&short_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_accepts_shadow_backend_kvm_flags_and_fails_closed_on_missing_paths() {
        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--shadow-backend",
            "kvm",
            "--shadow-vm-boot-script",
            "/opt/arkhe/tools/vm/vm-boot.py",
            "--shadow-base-disk",
            "/var/lib/arkhe/arkhe-os.qcow2",
            "--shadow-timeout-secs",
            "20",
        ])
        .unwrap();
        assert_eq!(cli.shadow_backend.as_deref(), Some("kvm"));
        assert_eq!(
            cli.shadow_vm_boot_script,
            Some(PathBuf::from("/opt/arkhe/tools/vm/vm-boot.py"))
        );
        assert_eq!(
            cli.shadow_base_disk,
            Some(PathBuf::from("/var/lib/arkhe/arkhe-os.qcow2"))
        );
        assert_eq!(cli.shadow_timeout_secs, Some(20));

        // Caminhos inexistentes devem falhar fechado ao construir o ShadowEvaluator.
        let err = arkhe_jules_daemon::build_shadow_evaluator_from_config(
            &arkhe_jules_daemon::ShadowBackendCliConfig {
                backend: cli.shadow_backend,
                vm_boot_script: cli.shadow_vm_boot_script,
                base_disk: cli.shadow_base_disk,
                timeout_secs: cli.shadow_timeout_secs,
            },
        )
        .err()
        .expect("configuração KVM com caminhos ausentes deve falhar fechado");
        assert!(err.to_string().contains("FAIL_CLOSED"));
    }

    #[test]
    fn cli_and_resolve_pinned_workload_id_enforce_fail_closed_pinning() {
        use arkhe_jules_core::Timestamp;
        use arkhe_jules_kernel::{SignerRole, TrustRootKeyEntry};

        let root_key = SigningKey::from_bytes(&[0x12u8; 32]);
        let safety_key = SigningKey::from_bytes(&[0x23u8; 32]);
        let weights_hash = ContentHash::hash(b"daemon-cli-weights-v1");
        let expected_wid = ContentHash::hash(b"daemon-cli-workload-v1");
        let other_wid = ContentHash::hash(b"daemon-cli-other-workload");
        let keys = vec![TrustRootKeyEntry {
            key_id: "safety-plane-v1".into(),
            role: SignerRole::SafetyPlane,
            verifying_key_hex: hex::encode(safety_key.verifying_key().as_bytes()),
            kms_key_version: None,
        }];

        let unpinned = TrustRootManifest::sign_with_model_weights_hash(
            1,
            Timestamp::from_secs(1_700_000_000),
            keys.clone(),
            weights_hash,
            &root_key,
        )
        .unwrap();
        let err_missing = resolve_pinned_workload_id(None, &unpinned).unwrap_err();
        assert!(err_missing.to_string().contains("FAIL_CLOSED"));

        let pinned = TrustRootManifest::sign_with_workload_id(
            1,
            Timestamp::from_secs(1_700_000_000),
            keys,
            weights_hash,
            expected_wid,
            &root_key,
        )
        .unwrap();
        assert_eq!(
            resolve_pinned_workload_id(None, &pinned).unwrap(),
            expected_wid
        );

        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--safety-plane-workload-id",
            &hex::encode(expected_wid.as_bytes()),
        ])
        .unwrap();
        assert_eq!(
            resolve_pinned_workload_id(cli.safety_plane_workload_id, &pinned).unwrap(),
            expected_wid
        );

        let err_mismatch =
            resolve_pinned_workload_id(Some(hex::encode(other_wid.as_bytes())), &pinned)
                .unwrap_err();
        assert!(err_mismatch.to_string().contains("FAIL_CLOSED"));

        let err_zero =
            resolve_pinned_workload_id(Some(hex::encode(ContentHash::ZERO.as_bytes())), &pinned)
                .unwrap_err();
        assert!(err_zero.to_string().contains("FAIL_CLOSED"));
    }
}
