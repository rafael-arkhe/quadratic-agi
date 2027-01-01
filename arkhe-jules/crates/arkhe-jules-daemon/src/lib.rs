#![deny(unused_must_use)]

pub mod ipc;
pub mod journal_actor;
pub(crate) mod journal_actor_commands;
pub(crate) mod journal_actor_recovery;
pub(crate) mod journal_actor_workers;
pub mod kms;
pub(crate) mod l10_audit_store;
pub mod l10_quarantine;
pub mod ood_policy;
pub mod operational_envelope;
pub mod policy;
pub mod prereg_lock;
pub(crate) mod reconcile_actor;
pub mod safety_plane;
pub mod service;
pub mod shadow_eval;
pub mod telemetry;

pub use ipc::{
    bind_restricted_unix_listener, check_daemon_health, read_frame, run_unix_server,
    run_unix_server_with_config, run_unix_server_with_shutdown,
    run_unix_server_with_shutdown_and_limit, serve_connection, shutdown_signal, write_frame,
    HardenedUnixIpcError, HardenedUnixServerConfig, IpcError, PeerAuthPolicy, ServerConfig,
    SocketCleanupGuard, DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, DEFAULT_SHUTDOWN_TIMEOUT,
    DEFAULT_SHUTDOWN_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNECTIONS,
};
pub use journal_actor::{
    AsyncSqliteJournal, JournalActorConfig, JournalRecoveryState, DEFAULT_READER_THREADS,
    DEFAULT_READ_QUEUE_CAPACITY, DEFAULT_WRITE_QUEUE_CAPACITY,
};
pub use kms::{HttpKmsSigner, KmsTlsConfig};
pub use l10_quarantine::{
    read_correlated_audit_log, sign_quarantine_order_pqc, verify_quarantine_order_pqc_any_trusted,
    L10BlockError, L10QuarantineGuard, DEFAULT_AUDIT_QUEUE_CAPACITY,
};
pub use policy::{approval_evidence_hash, promotion_approval_hash, JulesPolicy};
pub use prereg_lock::{
    PreregContainmentLock, PreregInvalidationRecord, PreregLockError, PREREG_RUN_INVALIDATED_CODE,
};
pub use safety_plane::{
    serve_safety_plane_connection, AsyncSafetyPlane, UnixSafetyPlaneClient,
    DEFAULT_SAFETY_PLANE_TIMEOUT,
};
pub use service::{
    derive_request_identity, verify_session_attestation, ContainmentOperationalEnvelope,
    CreatedSession, DaemonInitError, DaemonService, EnvelopeDecision, EnvelopeObservation,
    EnvelopePhase, ExecutedSession, JulesSessionExecutor, OodContainmentAction,
    OodContainmentVerdict, OodExecutionStage, OodFaultClass, OodFaultContainmentPolicy,
    RemoteSessionStatus, SessionExecutionError, SessionExecutor, CRASH_RECOVERY_QUARANTINE_REASON,
    DEFAULT_ADMITTED_TTL, DEFAULT_MAX_DISPATCH_LATENCY, DEFAULT_RECONCILE_BATCH_LIMIT,
    DEFAULT_RECONCILE_CONCURRENCY, DEFAULT_RECONCILE_POLL_TIMEOUT,
    DEFAULT_RECONCILE_QUEUE_CAPACITY, DEFAULT_RECONCILE_SWEEP_INTERVAL, ENVELOPE_HOLD_CODE,
    ENVELOPE_REVOKED_CODE, JOURNAL_HOLD_ACTIVE_CODE, JOURNAL_HOLD_RECOVERY_QUARANTINE_REASON,
};
pub use shadow_eval::{
    build_shadow_evaluator_from_config, canonical_effect_digest, detect_shadow_divergence,
    DeterministicEffectSimulator, DeterministicShadowEvaluator, InProcessShadowBackend,
    KvmSnapshotRecord, KvmVirtaxConfig, KvmVirtaxShadowBackend, ShadowActionRequest, ShadowBackend,
    ShadowBackendCliConfig, ShadowDivergenceReason, ShadowEffectSimulator, ShadowEffectSnapshot,
    ShadowEvalError, ShadowEvaluator, ShadowVerdict, SHADOW_EVAL_BACKEND_ERROR_CODE,
    SHADOW_EVAL_DIVERGENCE_CODE,
};
pub use telemetry::DaemonMetrics;

/// Carrega e valida `SandboxVerifierConfig` com análise JSON estrita AACA-F0.1
/// (`arkhe_strict_json`), rejeitando chaves duplicadas, colisões Unicode NFC,
/// profundidade acima de `DEFAULT_MAX_JSON_DEPTH` (32), surrogates inválidos,
/// tokens remanescentes e campos desconhecidos (`deny_unknown_fields`).
pub fn load_verifier_config(
    path: &std::path::Path,
) -> anyhow::Result<arkhe_jules_verifier::SandboxVerifierConfig> {
    use anyhow::Context;
    use std::io::Read;

    let file = std::fs::File::open(path).with_context(|| {
        format!(
            "falha ao abrir configuração do verificador em sandbox em {}",
            path.display()
        )
    })?;
    let mut raw = Vec::new();
    file.take((arkhe_jules_verifier::MAX_VERIFIER_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .with_context(|| {
            format!(
                "falha ao ler configuração do verificador em sandbox em {}",
                path.display()
            )
        })?;
    if raw.len() > arkhe_jules_verifier::MAX_VERIFIER_CONFIG_BYTES {
        anyhow::bail!(
            "FAIL_CLOSED: arquivo de configuração do verificador em {} excede o limite de {} bytes",
            path.display(),
            arkhe_jules_verifier::MAX_VERIFIER_CONFIG_BYTES
        );
    }
    let config: arkhe_jules_verifier::SandboxVerifierConfig =
        arkhe_strict_json::from_slice_strict(&raw, arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH)
            .map_err(|err| {
                anyhow::anyhow!(
                    "FAIL_CLOSED: falha ao interpretar JSON estrito F0.1 de SandboxVerifierConfig em {}: {err}",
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
