#![deny(unused_must_use)]

use anyhow::{Context, Result};
use arkhe_jules_core::{ContentHash, DaemonResponse, DEFAULT_DAEMON_SOCKET_PATH};
use arkhe_jules_daemon::{
    bind_restricted_unix_listener, check_daemon_health, run_unix_server_with_shutdown,
    shutdown_signal, AsyncSqliteJournal, DaemonService, DeterministicShadowEvaluator,
    HttpKmsSigner, JulesSessionExecutor, KmsTlsConfig, KvmVirtaxConfig, KvmVirtaxShadowBackend,
    PeerAuthPolicy, ShadowEvaluator, UnixSafetyPlaneClient, DEFAULT_SAFETY_PLANE_TIMEOUT,
    DEFAULT_SHUTDOWN_TIMEOUT_SECS,
};
use arkhe_jules_kernel::TrustRootManifest;
use arkhe_jules_router::ReviewPolicy;
use clap::Parser;
use ed25519_dalek::VerifyingKey;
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
    /// UIDs de peers Unix autorizados via SO_PEERCRED (padrão: UID do processo atual).
    #[arg(long = "allowed-peer-uid")]
    allowed_peer_uids: Vec<u32>,
    /// Permite autoaceitação quando a política e todos os testes aprovarem.
    #[arg(long, default_value_t = false)]
    auto_accept: bool,
    /// Backend de avaliação sombra pré-execução (`deterministic` ou `kvm`, env: `ARKHE_SHADOW_BACKEND`).
    #[arg(long)]
    shadow_backend: Option<String>,
    /// Caminho do script `vm-boot.py` para avaliação sombra KVM (env: `ARKHE_SHADOW_VM_BOOT_SCRIPT`).
    #[arg(long)]
    shadow_vm_boot_script: Option<PathBuf>,
    /// Caminho do disco base qcow2 somente-leitura para avaliação sombra KVM (env: `ARKHE_SHADOW_BASE_DISK`).
    #[arg(long)]
    shadow_base_disk: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum ShadowBackendConfig {
    Deterministic,
    KvmVirtax(KvmVirtaxConfig),
}

fn resolve_shadow_backend_config_from(
    cli_backend: Option<String>,
    cli_vm_boot_script: Option<PathBuf>,
    cli_base_disk: Option<PathBuf>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<ShadowBackendConfig> {
    let raw_backend = cli_backend
        .or_else(|| env_lookup("ARKHE_SHADOW_BACKEND"))
        .unwrap_or_else(|| "deterministic".to_string());
    let normalized = raw_backend.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | "deterministic" | "in-process" | "in_process" => {
            Ok(ShadowBackendConfig::Deterministic)
        }
        "kvm" | "kvm-virtax" | "kvm_virtax" => {
            let vm_boot_script = cli_vm_boot_script
                .or_else(|| env_lookup("ARKHE_SHADOW_VM_BOOT_SCRIPT").map(PathBuf::from))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "FAIL_CLOSED: --shadow-vm-boot-script ou ARKHE_SHADOW_VM_BOOT_SCRIPT é obrigatório no modo KVM"
                    )
                })?;
            let base_disk = cli_base_disk
                .or_else(|| env_lookup("ARKHE_SHADOW_BASE_DISK").map(PathBuf::from))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "FAIL_CLOSED: --shadow-base-disk ou ARKHE_SHADOW_BASE_DISK é obrigatório no modo KVM"
                    )
                })?;
            if !vm_boot_script.is_file() {
                anyhow::bail!(
                    "FAIL_CLOSED: script vm-boot.py configurado não existe: {}",
                    vm_boot_script.display()
                );
            }
            if !base_disk.is_file() {
                anyhow::bail!(
                    "FAIL_CLOSED: disco base qcow2 configurado não existe: {}",
                    base_disk.display()
                );
            }
            Ok(ShadowBackendConfig::KvmVirtax(KvmVirtaxConfig::new(
                vm_boot_script,
                base_disk,
            )))
        }
        other => anyhow::bail!(
            "FAIL_CLOSED: backend sombra inválido '{other}' (esperado 'deterministic' ou 'kvm')"
        ),
    }
}

fn build_shadow_evaluator(config: ShadowBackendConfig) -> Arc<dyn ShadowEvaluator> {
    match config {
        ShadowBackendConfig::Deterministic => {
            Arc::new(DeterministicShadowEvaluator::in_process())
        }
        ShadowBackendConfig::KvmVirtax(cfg) => Arc::new(DeterministicShadowEvaluator::new(
            Arc::new(KvmVirtaxShadowBackend::new(cfg)),
        )),
    }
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
    let shadow_backend_config = resolve_shadow_backend_config_from(
        cli.shadow_backend,
        cli.shadow_vm_boot_script,
        cli.shadow_base_disk,
        |k| std::env::var(k).ok(),
    )
    .context("configuração fail-closed do backend sombra falhou")?;
    let shadow_evaluator = build_shadow_evaluator(shadow_backend_config);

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
    let safety_plane = Arc::new(UnixSafetyPlaneClient::new(
        safety_plane_socket,
        safety_plane_timeout,
    ));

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
    .context("inicialização fail-closed do arkhe-jules-daemon falhou")?
    .with_shadow_evaluator(shadow_evaluator);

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
    fn daemon_cli_wires_kvm_shadow_backend_and_rejects_missing_disk() {
        let unique = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(format!("arkhe-daemon-cli-kvm-{unique}"));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let script_path = tmp_dir.join("vm-boot.py");
        let disk_path = tmp_dir.join("base.qcow2");
        std::fs::write(&script_path, "#!/usr/bin/env python3\n").unwrap();
        std::fs::write(&disk_path, b"FAKE_QCOW2").unwrap();

        // 1. Flags CLI configuram KvmVirtaxShadowBackend com caminhos válidos
        let cli = DaemonCli::try_parse_from([
            "arkhe-jules-daemon",
            "--shadow-backend",
            "kvm",
            "--shadow-vm-boot-script",
            script_path.to_str().unwrap(),
            "--shadow-base-disk",
            disk_path.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = resolve_shadow_backend_config_from(
            cli.shadow_backend,
            cli.shadow_vm_boot_script,
            cli.shadow_base_disk,
            |_| None,
        )
        .expect("config KVM via CLI deve ser aceita");
        match &cfg {
            ShadowBackendConfig::KvmVirtax(kvm_cfg) => {
                assert_eq!(kvm_cfg.vm_boot_script, script_path);
                assert_eq!(kvm_cfg.base_disk, disk_path);
                assert!(kvm_cfg.require_airgapped_nic_none);
            }
            ShadowBackendConfig::Deterministic => {
                panic!("esperava ShadowBackendConfig::KvmVirtax");
            }
        }
        let _evaluator = build_shadow_evaluator(cfg);

        // 2. Variáveis de ambiente configuram KvmVirtaxShadowBackend
        let env_cfg = resolve_shadow_backend_config_from(None, None, None, |key| match key {
            "ARKHE_SHADOW_BACKEND" => Some("kvm".into()),
            "ARKHE_SHADOW_VM_BOOT_SCRIPT" => Some(script_path.to_string_lossy().into_owned()),
            "ARKHE_SHADOW_BASE_DISK" => Some(disk_path.to_string_lossy().into_owned()),
            _ => None,
        })
        .expect("config KVM via env deve ser aceita");
        assert!(matches!(env_cfg, ShadowBackendConfig::KvmVirtax(_)));

        // 3. Disco base inexistente falha fechado na subida
        let missing_disk = tmp_dir.join("inexistente.qcow2");
        let err = resolve_shadow_backend_config_from(
            Some("kvm".into()),
            Some(script_path.clone()),
            Some(missing_disk),
            |_| None,
        )
        .expect_err("disco base ausente deve falhar fechado");
        assert!(err.to_string().contains("FAIL_CLOSED"));

        // 4. Backend desconhecido falha fechado
        let err_backend = resolve_shadow_backend_config_from(
            Some("desconhecido".into()),
            None,
            None,
            |_| None,
        )
        .expect_err("backend desconhecido deve falhar fechado");
        assert!(err_backend.to_string().contains("FAIL_CLOSED"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
