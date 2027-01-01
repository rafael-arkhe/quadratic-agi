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
    run_unix_server_with_config, run_unix_server_with_shutdown, serve_connection, shutdown_signal,
    write_frame, HardenedUnixIpcError, HardenedUnixServerConfig, IpcError, PeerAuthPolicy,
    SocketCleanupGuard, DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
};
pub use journal_actor::{
    AsyncSqliteJournal, JournalActorConfig, JournalRecoveryState, DEFAULT_READER_THREADS,
    DEFAULT_READ_QUEUE_CAPACITY, DEFAULT_WRITE_QUEUE_CAPACITY,
};
pub use kms::{HttpKmsSigner, KmsTlsConfig};
pub use l10_quarantine::{
    read_correlated_audit_log, L10BlockError, L10QuarantineGuard, DEFAULT_AUDIT_QUEUE_CAPACITY,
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
