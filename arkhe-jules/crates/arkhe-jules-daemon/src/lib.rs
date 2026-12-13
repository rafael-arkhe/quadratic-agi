pub mod ipc;
pub mod journal;
pub mod kms;
pub mod policy;
pub mod safety_plane;
pub mod service;
pub mod telemetry;

pub use ipc::{
    bind_restricted_unix_listener, check_daemon_health, read_frame, run_unix_server,
    run_unix_server_with_shutdown, serve_connection, shutdown_signal, write_frame, IpcError,
    PeerAuthPolicy, SocketCleanupGuard, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
};
pub use journal::{DaemonJournal, JournalBackend};
pub use kms::HttpKmsSigner;
pub use policy::{approval_evidence_hash, promotion_approval_hash, JulesPolicy};
pub use safety_plane::{
    serve_safety_plane_connection, SafetyPlaneRequest, SafetyPlaneResponse, UnixSocketSafetyPlane,
    DEFAULT_SAFETY_PLANE_TIMEOUT,
};
pub use service::{
    derive_request_identity, CreatedSession, DaemonInitError, DaemonService, ExecutedSession,
    JulesSessionExecutor, RemoteSessionStatus, SessionExecutionError, SessionExecutor,
    CRASH_RECOVERY_QUARANTINE_REASON,
};
