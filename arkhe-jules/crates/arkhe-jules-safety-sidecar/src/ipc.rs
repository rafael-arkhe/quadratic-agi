use crate::{
    AsyncSafetyPlane, HealthIpcRequest, HealthIpcResponse, SafetyPlaneSidecar, SidecarError,
    SidecarEvalRequest, SidecarEvalResponse, SidecarIpcRequest, DEFAULT_MAX_CONCURRENT_EVALS,
};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_jules_core::{
    sanitize_w3c_traceparent, ContentHash, GatePhase, LoopbackMetricsBind, LoopbackOtlpEndpoint,
    WorkIntent, MAX_IPC_FRAME_BYTES, SIDECAR_OTLP_ENDPOINT_ENV_VARS,
};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use arkhe_supervisor::{serve_unix_ipc_with_lifecycle, ShutdownToken, UnixIpcLifecycleReport};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::Instrument;

pub const DEFAULT_SIDECAR_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_SIDECAR_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Métricas operacionais Prometheus do `arkhe-jules-safety-sidecar` (baixa cardinalidade).
#[derive(Debug, Default)]
pub struct SidecarMetrics {
    pub(crate) ipc_requests_evaluate: std::sync::atomic::AtomicU64,
    pub(crate) ipc_requests_health: std::sync::atomic::AtomicU64,
    pub(crate) ipc_requests_invalid: std::sync::atomic::AtomicU64,
    pub(crate) decisions_cleared: std::sync::atomic::AtomicU64,
    pub(crate) decisions_veto: std::sync::atomic::AtomicU64,
    pub(crate) decisions_epistemic_hold: std::sync::atomic::AtomicU64,
    pub(crate) decisions_error: std::sync::atomic::AtomicU64,
    pub(crate) traceparent_propagated: std::sync::atomic::AtomicU64,
    pub(crate) eval_duration_sum_micros: std::sync::atomic::AtomicU64,
    pub(crate) eval_duration_count: std::sync::atomic::AtomicU64,
    pub(crate) eval_duration_buckets: [std::sync::atomic::AtomicU64; 10],
}

const METRICS_HISTOGRAM_BUCKETS_SECS: [f64; 10] =
    [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5];
const METRICS_HTTP_MAX_REQUEST_BYTES: usize = 4096;
const METRICS_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_HTTP_OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_millis(50);
const METRICS_HTTP_503_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// Limite máximo de conexões HTTP simultâneas aceitas por `serve_loopback_metrics` (proteção contra DoS local).
pub const METRICS_HTTP_MAX_CONCURRENT_CONNECTIONS: usize = 16;

impl SidecarMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_ipc_evaluate(&self) {
        self.ipc_requests_evaluate.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ipc_health(&self) {
        self.ipc_requests_health.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ipc_invalid(&self) {
        self.ipc_requests_invalid.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_traceparent_propagated(&self) {
        self.traceparent_propagated.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_decision(&self, resp: &SidecarEvalResponse, duration: Duration) {
        match resp {
            SidecarEvalResponse::Cleared(_) => {
                self.decisions_cleared.fetch_add(1, Ordering::Relaxed);
            }
            SidecarEvalResponse::Rejected(_) => {
                self.decisions_veto.fetch_add(1, Ordering::Relaxed);
            }
            SidecarEvalResponse::EpistemicHold(_) => {
                self.decisions_epistemic_hold
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        self.record_duration(duration);
    }

    pub fn record_decision_error(&self, duration: Duration) {
        self.decisions_error.fetch_add(1, Ordering::Relaxed);
        self.record_duration(duration);
    }

    fn record_duration(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        let micros = duration.as_micros().min(u64::MAX as u128) as u64;
        self.eval_duration_sum_micros
            .fetch_add(micros, Ordering::Relaxed);
        self.eval_duration_count.fetch_add(1, Ordering::Relaxed);
        for (idx, bound) in METRICS_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            if secs <= *bound {
                self.eval_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Renderiza o snapshot Prometheus em formato texto `0.0.4`.
    pub fn render_prometheus(&self, health_ready: bool) -> String {
        let mut out = String::with_capacity(1536);
        let eval_req = self.ipc_requests_evaluate.load(Ordering::Relaxed);
        let health_req = self.ipc_requests_health.load(Ordering::Relaxed);
        let invalid_req = self.ipc_requests_invalid.load(Ordering::Relaxed);
        let cleared = self.decisions_cleared.load(Ordering::Relaxed);
        let veto = self.decisions_veto.load(Ordering::Relaxed);
        let hold = self.decisions_epistemic_hold.load(Ordering::Relaxed);
        let errors = self.decisions_error.load(Ordering::Relaxed);
        let traceparent = self.traceparent_propagated.load(Ordering::Relaxed);
        let count = self.eval_duration_count.load(Ordering::Relaxed);
        let sum_secs = self.eval_duration_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;

        let _ = writeln!(
            out,
            "# HELP arkhe_safety_sidecar_ipc_requests_total Total de requisições IPC recebidas pelo sidecar de segurança."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_safety_sidecar_ipc_requests_total counter"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_ipc_requests_total{{command=\"evaluate\"}} {eval_req}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_ipc_requests_total{{command=\"health\"}} {health_req}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_ipc_requests_total{{command=\"invalid\"}} {invalid_req}"
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_safety_sidecar_decisions_total Total de decisões de segurança emitidas pelo sidecar."
        );
        let _ = writeln!(out, "# TYPE arkhe_safety_sidecar_decisions_total counter");
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_decisions_total{{decision=\"cleared\"}} {cleared}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_decisions_total{{decision=\"veto\"}} {veto}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_decisions_total{{decision=\"epistemic_hold\"}} {hold}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_decisions_total{{decision=\"error\"}} {errors}"
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_safety_sidecar_traceparent_propagated_total Total de avaliações IPC correlacionadas com W3C traceparent."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_safety_sidecar_traceparent_propagated_total counter"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_traceparent_propagated_total {traceparent}"
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_safety_sidecar_evaluation_duration_seconds Latência das avaliações do plano de segurança no sidecar."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_safety_sidecar_evaluation_duration_seconds histogram"
        );
        for (idx, bound) in METRICS_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            let bucket_val = self.eval_duration_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "arkhe_safety_sidecar_evaluation_duration_seconds_bucket{{le=\"{bound}\"}} {bucket_val}"
            );
        }
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_evaluation_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_evaluation_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_evaluation_duration_seconds_count {count}"
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_safety_sidecar_health_ready Prontidão operacional atual do sidecar de segurança (1=pronto, 0=indisponível)."
        );
        let _ = writeln!(out, "# TYPE arkhe_safety_sidecar_health_ready gauge");
        let _ = writeln!(
            out,
            "arkhe_safety_sidecar_health_ready {}",
            if health_ready { 1 } else { 0 }
        );
        out
    }
}

/// Valida fail-closed um endpoint OTLP configurado via variável de ambiente sob CG-7.
pub fn validate_loopback_otlp_endpoint(
    env_var: &str,
    endpoint: &str,
) -> Result<LoopbackOtlpEndpoint, String> {
    LoopbackOtlpEndpoint::parse(endpoint).map_err(|err| format!("{err} (variável {env_var})"))
}

/// Inicializa o runtime de telemetria JSON + W3C `traceparent` do `arkhe-jules-safety-sidecar`
/// preservando o invariante CG-7 (zero egress externo; rejeita fail-closed qualquer endpoint
/// OTLP não-loopback em todas as variáveis OTLP e não abre sockets de rede quando ausentes).
pub async fn init_sidecar_telemetry() -> Result<arkhe_telemetry::TelemetryGuard, String> {
    for env_var in SIDECAR_OTLP_ENDPOINT_ENV_VARS {
        if let Ok(endpoint) = std::env::var(env_var) {
            if !endpoint.trim().is_empty() {
                validate_loopback_otlp_endpoint(env_var, &endpoint)?;
            }
        }
    }
    arkhe_telemetry::init(
        "arkhe-jules-safety-sidecar",
        "info,arkhe_jules_safety_sidecar=info",
    )
    .await
}

/// Abre um `TcpListener` assíncrono validado fail-closed como exclusivamente loopback (CG-7).
pub fn bind_loopback_metrics_listener(
    bind: LoopbackMetricsBind,
) -> Result<tokio::net::TcpListener, SidecarError> {
    let addr = bind.addr();
    if !addr.ip().is_loopback() {
        return Err(SidecarError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("FAIL_CLOSED: endereço de métricas '{addr}' não é loopback (CG-7)"),
        )));
    }
    let std_listener = std::net::TcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    Ok(tokio::net::TcpListener::from_std(std_listener)?)
}

async fn handle_metrics_http_connection<F>(
    mut stream: TcpStream,
    render_metrics: Arc<F>,
    _permit: OwnedSemaphorePermit,
) where
    F: Fn() -> String + Send + Sync + 'static,
{
    let mut buf = [0u8; METRICS_HTTP_MAX_REQUEST_BYTES];
    let n = match tokio::time::timeout(METRICS_HTTP_IO_TIMEOUT, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req_head = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");

    let response = if method != "GET" {
        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string()
    } else if path != "/metrics" {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    } else {
        let body = render_metrics();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    };
    let _ = tokio::time::timeout(METRICS_HTTP_IO_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;
}

/// Serve `GET /metrics` em loopback até o sinal `shutdown` resolver.
pub async fn serve_loopback_metrics<F, S>(
    listener: tokio::net::TcpListener,
    render_metrics: F,
    shutdown: S,
) -> Result<(), SidecarError>
where
    F: Fn() -> String + Send + Sync + 'static,
    S: std::future::Future<Output = ()>,
{
    let local_addr = listener.local_addr()?;
    if !local_addr.ip().is_loopback() {
        return Err(SidecarError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("FAIL_CLOSED: listener de métricas '{local_addr}' não é loopback (CG-7)"),
        )));
    }
    let render_metrics = Arc::new(render_metrics);
    let conn_semaphore = Arc::new(Semaphore::new(METRICS_HTTP_MAX_CONCURRENT_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((mut stream, _)) => {
                        match Arc::clone(&conn_semaphore).try_acquire_owned() {
                            Ok(permit) => {
                                let render = Arc::clone(&render_metrics);
                                tokio::spawn(handle_metrics_http_connection(stream, render, permit));
                            }
                            Err(_) => {
                                tracing::warn!(
                                    max_connections = METRICS_HTTP_MAX_CONCURRENT_CONNECTIONS,
                                    "limite de concorrência HTTP loopback de métricas atingido; rejeitando conexão com 503"
                                );
                                let _ = tokio::time::timeout(
                                    METRICS_HTTP_OVERLOAD_WRITE_TIMEOUT,
                                    async {
                                        stream.write_all(METRICS_HTTP_503_RESPONSE).await?;
                                        stream.shutdown().await?;
                                        Ok::<(), std::io::Error>(())
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "erro ao aceitar conexão HTTP loopback de métricas");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Política de autenticação de peers Unix via `SO_PEERCRED`.
#[derive(Debug, Clone)]
pub struct PeerAuthPolicy {
    allowed_uids: HashSet<u32>,
}

impl PeerAuthPolicy {
    pub fn from_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    pub fn current_process_uid() -> Result<Self, std::io::Error> {
        let uid = std::fs::metadata("/proc/self")?.uid();
        Ok(Self::from_uids([uid]))
    }

    pub fn is_allowed(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }
}

async fn read_json_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, SidecarError> {
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut line = String::new();
    let n = tokio::time::timeout(timeout, limited.read_line(&mut line))
        .await
        .map_err(|_| SidecarError::Timeout)??;
    if n == 0 || n > max_bytes {
        return Err(SidecarError::InvalidFrame(n));
    }
    Ok(line)
}

async fn write_json_line<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(), SidecarError> {
    let encoded = encode_json_line(msg).map_err(|e| SidecarError::Protocol(e.to_string()))?;
    if encoded.is_empty() || encoded.len() > max_bytes {
        return Err(SidecarError::InvalidFrame(encoded.len()));
    }
    tokio::time::timeout(timeout, async {
        writer.write_all(&encoded).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| SidecarError::Timeout)??;
    Ok(())
}

/// Binds a restricted (`0o600`) Unix domain socket inside a `0o700` parent directory
/// for the out-of-process safety sidecar. No network sockets are ever opened (CG-7 isolation).
pub fn bind_sidecar_unix_listener(socket_path: &Path) -> Result<UnixListener, SidecarError> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            if !parent.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let current_uid = std::fs::metadata("/proc/self")?.uid();
            if std::fs::metadata(parent)?.uid() == current_uid {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
            let mode = std::fs::metadata(parent)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(SidecarError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sidecar socket parent directory {} has insecure permissions {:o} (expected 0o700)",
                        parent.display(),
                        mode
                    ),
                )));
            }
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Constrói o `HealthRegistry` padrão do sidecar semântico (somente IPC Unix, sem TCP).
pub fn build_sidecar_health_registry(sidecar: &Arc<SafetyPlaneSidecar>) -> HealthRegistry {
    let sidecar_classifier = Arc::clone(sidecar);
    let sidecar_lease = Arc::clone(sidecar);
    HealthRegistry::new("arkhe-jules-safety-sidecar")
        .with_check(SyncHealthCheck::new("classifier", move || {
            sidecar_classifier.is_classifier_ready() && !sidecar_classifier.key_id().is_empty()
        }))
        .with_check(SyncHealthCheck::new("safety_epoch_lease", move || {
            sidecar_lease.is_lease_ready()
        }))
}

async fn handle_sidecar_connection(
    mut stream: UnixStream,
    sidecar: Arc<SafetyPlaneSidecar>,
    health: Arc<HealthRegistry>,
    peer_auth: Arc<PeerAuthPolicy>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) {
    let cred = match stream.peer_cred() {
        Ok(cred) => cred,
        Err(err) => {
            tracing::warn!(error = %err, "failed to read SO_PEERCRED for sidecar IPC peer");
            return;
        }
    };
    let peer_uid = cred.uid();
    if !peer_auth.is_allowed(peer_uid) {
        tracing::warn!(
            peer_uid,
            peer_pid = ?cred.pid(),
            "rejected unauthorized sidecar IPC peer"
        );
        return;
    }

    let req_line = match read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, io_timeout).await {
        Ok(line) => line,
        Err(_) => return,
    };

    let req: SidecarIpcRequest = match decode_json_line(&req_line) {
        Ok(r) => r,
        Err(_) => {
            sidecar.metrics().record_ipc_invalid();
            return;
        }
    };

    match req {
        SidecarIpcRequest::Health(HealthIpcRequest::Health) => {
            sidecar.metrics().record_ipc_health();
            let report = health.readiness().await;
            let resp = HealthIpcResponse::from_report(report);
            let _ = write_json_line(&mut stream, &resp, MAX_IPC_FRAME_BYTES, io_timeout).await;
        }
        SidecarIpcRequest::Evaluate(eval_req) => {
            let metrics = sidecar.metrics();
            metrics.record_ipc_evaluate();
            let phase = eval_req.phase;
            let eval_span = tracing::info_span!("sidecar.ipc.evaluate", phase = ?phase);
            if let Some(tp) = sanitize_w3c_traceparent(eval_req.traceparent.as_deref()) {
                metrics.record_traceparent_propagated();
                let mut carrier = HashMap::with_capacity(1);
                carrier.insert("traceparent".to_string(), tp);
                arkhe_telemetry::restore_parent(&eval_span, &carrier);
            }

            async move {
                let started = Instant::now();
                let permit =
                    match tokio::time::timeout(io_timeout, eval_semaphore.acquire_owned()).await {
                        Ok(Ok(permit)) => permit,
                        Ok(Err(err)) => {
                            metrics.record_decision_error(started.elapsed());
                            tracing::error!(error = %err, "sidecar evaluation semaphore closed");
                            return;
                        }
                        Err(_) => {
                            metrics.record_decision_error(started.elapsed());
                            tracing::error!(
                                timeout_ms = io_timeout.as_millis() as u64,
                                "timed out waiting for sidecar evaluation semaphore permit"
                            );
                            return;
                        }
                    };
                let resp = match sidecar.evaluate_request_blocking(eval_req).await {
                    Ok(resp) => {
                        metrics.record_decision(&resp, started.elapsed());
                        let decision_label = match &resp {
                            SidecarEvalResponse::Cleared(_) => "cleared",
                            SidecarEvalResponse::Rejected(_) => "veto",
                            SidecarEvalResponse::EpistemicHold(_) => "epistemic_hold",
                        };
                        tracing::info!(
                            decision = decision_label,
                            phase = ?phase,
                            "avaliação IPC do plano de segurança concluída"
                        );
                        resp
                    }
                    Err(err) => {
                        metrics.record_decision_error(started.elapsed());
                        tracing::error!(error = %err, "sidecar blocking evaluation task failed");
                        return;
                    }
                };
                drop(permit);
                let _ = write_json_line(&mut stream, &resp, MAX_IPC_FRAME_BYTES, io_timeout).await;
            }
            .instrument(eval_span)
            .await;
        }
    }
}

async fn run_sidecar_unix_server_with_shutdown_and_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    peer_auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    let health = build_sidecar_health_registry(&sidecar);
    let report = serve_unix_ipc_with_lifecycle(
        listener,
        health,
        shutdown,
        drain_timeout,
        move |stream, health| {
            let sidecar = Arc::clone(&sidecar);
            let peer_auth = Arc::clone(&peer_auth);
            let eval_semaphore = Arc::clone(&eval_semaphore);
            async move {
                handle_sidecar_connection(
                    stream,
                    sidecar,
                    health,
                    peer_auth,
                    eval_semaphore,
                    io_timeout,
                )
                .await;
            }
        },
        || async {},
    )
    .await?;
    Ok(report)
}

#[cfg(test)]
pub(crate) async fn run_sidecar_unix_server_with_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    peer_auth: Arc<PeerAuthPolicy>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<(), SidecarError> {
    let (_trigger, shutdown) = ShutdownToken::pair();
    let _report = run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        peer_auth,
        shutdown,
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
        eval_semaphore,
        io_timeout,
    )
    .await?;
    drop(_trigger);
    Ok(())
}

/// Executa o servidor IPC Unix do sidecar sob `arkhe_supervisor::serve_unix_ipc_with_lifecycle`,
/// impondo autenticação explícita de peer (`SO_PEERCRED`), drenagem limitada e isolamento UDS (CG-7).
pub async fn run_sidecar_unix_server_with_peer_auth(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    peer_auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    let eval_semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_EVALS));
    run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        peer_auth,
        shutdown,
        drain_timeout,
        eval_semaphore,
        Duration::from_secs(5),
    )
    .await
}

/// Executa o servidor IPC Unix do sidecar sob `arkhe_supervisor::serve_unix_ipc_with_lifecycle`,
/// garantindo autenticação `SO_PEERCRED`, rastreamento `JoinSet`, drenagem limitada,
/// limpeza de socket verificada por inode e isolamento completo sem TCP (CG-7).
pub async fn run_sidecar_unix_server_with_shutdown(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    run_sidecar_unix_server_with_peer_auth(listener, sidecar, auth, shutdown, drain_timeout).await
}

/// Runs the Unix domain socket accept loop for the out-of-process safety-plane sidecar
/// using OS shutdown signals (`SIGTERM`/`SIGINT`) and bounded drain via `arkhe-supervisor`.
pub async fn run_sidecar_unix_server(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
) -> Result<(), SidecarError> {
    let _report = run_sidecar_unix_server_with_shutdown(
        listener,
        sidecar,
        auth,
        ShutdownToken::with_os_signals(),
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
    )
    .await?;
    Ok(())
}

/// Fail-closed Unix domain socket client communicating with the isolated out-of-process
/// `arkhe-jules-safety-sidecar` binary using canonical newline-delimited JSON framing
/// (`arkhe-safety-protocol`) and a strict request timeout.
#[derive(Debug, Clone)]
pub struct UnixSafetyPlaneClient {
    socket_path: PathBuf,
    timeout: Duration,
    expected_workload_id: Option<ContentHash>,
}

impl UnixSafetyPlaneClient {
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
            expected_workload_id: None,
        }
    }

    /// Fixa o `workload_id` esperado no consumidor IPC, rejeitando fail-closed qualquer recibo
    /// emitido por workload distinto ou com `ContentHash::ZERO`.
    pub fn with_expected_workload_id(
        mut self,
        workload_id: ContentHash,
    ) -> Result<Self, SidecarError> {
        if workload_id == ContentHash::ZERO {
            return Err(SidecarError::InvalidWorkloadId(
                "expected_workload_id não pode ser ContentHash::ZERO".into(),
            ));
        }
        self.expected_workload_id = Some(workload_id);
        Ok(self)
    }

    fn validate_response_workload_id(
        &self,
        resp: &SidecarEvalResponse,
    ) -> Result<(), SidecarError> {
        let receipt_workload_id = match resp {
            SidecarEvalResponse::Cleared(c) => Some(c.workload_id),
            SidecarEvalResponse::Rejected(r) => Some(r.workload_id),
            SidecarEvalResponse::EpistemicHold(_) => None,
        };
        if let Some(actual) = receipt_workload_id {
            if actual == ContentHash::ZERO {
                return Err(SidecarError::WorkloadAttestationFailed(
                    "recibo do sidecar recebido sem workload_id verificado (ContentHash::ZERO)"
                        .into(),
                ));
            }
            let Some(expected) = self.expected_workload_id else {
                return Err(SidecarError::WorkloadAttestationFailed(
                    "expected_workload_id não configurado no UnixSafetyPlaneClient (fail-closed)"
                        .into(),
                ));
            };
            if actual != expected {
                return Err(SidecarError::WorkloadAttestationFailed(format!(
                    "recibo do sidecar com workload_id divergente (esperado={expected}, recebido={actual})"
                )));
            }
        }
        Ok(())
    }

    /// Consulta a prontidão do sidecar via comando IPC `{"command":"health"}` sobre UDS.
    pub async fn check_health(&self) -> Result<HealthIpcResponse, SidecarError> {
        let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| SidecarError::Timeout)??;
        write_json_line(
            &mut stream,
            &HealthIpcRequest::Health,
            MAX_IPC_FRAME_BYTES,
            self.timeout,
        )
        .await?;
        let resp_line = read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: HealthIpcResponse =
            decode_json_line(&resp_line).map_err(|e| SidecarError::Protocol(e.to_string()))?;
        Ok(resp)
    }

    /// Queries the sidecar's live readiness and classifier health over its Unix socket.
    pub async fn health(&self) -> Result<HealthIpcResponse, SidecarError> {
        self.check_health().await
    }

    pub async fn evaluate_raw(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SidecarEvalResponse, SidecarError> {
        let req = SidecarEvalRequest {
            intent: intent.clone(),
            policy_digest: *policy_digest,
            phase,
            authority_token: None,
            required_capability: None,
            requested_stage: None,
            acal_signal: None,
            traceparent: sanitize_w3c_traceparent(
                arkhe_telemetry::current_traceparent().as_deref(),
            ),
        };
        self.evaluate_raw_request(&req).await
    }

    /// Envia uma `SidecarEvalRequest` completa (incluindo `AuthorityToken` e estágio graduado)
    /// ao sidecar sobre socket Unix e retorna a resposta canônica.
    pub async fn evaluate_raw_request(
        &self,
        req: &SidecarEvalRequest,
    ) -> Result<SidecarEvalResponse, SidecarError> {
        let mut outbound = req.clone();
        if outbound.traceparent.is_none() {
            outbound.traceparent =
                sanitize_w3c_traceparent(arkhe_telemetry::current_traceparent().as_deref());
        } else {
            outbound.traceparent = sanitize_w3c_traceparent(outbound.traceparent.as_deref());
        }
        let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| SidecarError::Timeout)??;
        write_json_line(&mut stream, &outbound, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp_line = read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: SidecarEvalResponse =
            decode_json_line(&resp_line).map_err(|e| SidecarError::Protocol(e.to_string()))?;
        self.validate_response_workload_id(&resp)?;
        Ok(resp)
    }
}

#[async_trait]
impl AsyncSafetyPlane for UnixSafetyPlaneClient {
    async fn evaluate_intent(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        let resp = self
            .evaluate_raw(intent, policy_digest, phase)
            .await
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;
        match resp {
            SidecarEvalResponse::Cleared(clearance) => Ok(clearance),
            SidecarEvalResponse::Rejected(_) | SidecarEvalResponse::EpistemicHold(_) => {
                Err(ContainmentRejection::RejectedAuthorityViolation)
            }
        }
    }

    async fn check_health(&self) -> Result<HealthIpcResponse, SidecarError> {
        UnixSafetyPlaneClient::check_health(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::PinnedSemanticClassifier;
    use crate::{
        SafetyEpochLease, SafetyEpochLeaseVerifier, SharedMemoryLeaseBus,
        DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
    };
    use arkhe_health::ComponentStatus;
    use arkhe_jules_core::Timestamp;
    use ed25519_dalek::SigningKey;

    fn write_lease(
        lease_path: &Path,
        key_id: &str,
        lease_key: &SigningKey,
        issued_at_unix_secs: u64,
        ttl_secs: u64,
    ) {
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 1_000,
            juno_block_time_secs: issued_at_unix_secs,
            juno_block_hash: "juno_hash_ipc_health_test".into(),
            evm_proof_hash: hex::encode(crate::derive_evm_proof_hash(
                1_000,
                issued_at_unix_secs,
                "juno_hash_ipc_health_test",
            )),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs,
            ttl_secs,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with(key_id, lease_key);
        SharedMemoryLeaseBus::new(lease_path)
            .write_lease(&lease)
            .expect("write safety epoch lease");
    }

    #[tokio::test]
    async fn ipc_health_returns_not_ready_when_lease_missing_or_expired() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-sidecar-ipc-lease-health-{}-{}",
            std::process::id(),
            Timestamp::now().0
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Com lease_verifier obrigatório: ausente -> não pronto; válido -> pronto; expirado -> não pronto.
        let sock = dir.join("lease.sock");
        let lease_path = dir.join("lease.json");
        let lease_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifier = Arc::new(
            SafetyEpochLeaseVerifier::with_single_key("ipc-lease-v1", lease_key.verifying_key())
                .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
        );
        let sidecar = Arc::new(SafetyPlaneSidecar::new(
            "safety-ipc-lease",
            SigningKey::from_bytes(&[0x43u8; 32]),
            PinnedSemanticClassifier::load_default().unwrap(),
            60,
            verifier,
        ));
        let listener = bind_sidecar_unix_listener(&sock).unwrap();
        let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
        let (trigger, shutdown) = ShutdownToken::pair();
        let server = tokio::spawn(run_sidecar_unix_server_with_shutdown(
            listener,
            sidecar,
            auth,
            shutdown,
            Duration::from_secs(2),
        ));

        let client = UnixSafetyPlaneClient::new(&sock, Duration::from_secs(2));

        // Arquivo de lease ausente
        let health_missing = client.check_health().await.unwrap();
        assert!(!health_missing.ready);
        assert_eq!(
            health_missing.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Unavailable)
        );

        // Lease nominal válido
        let now = Timestamp::now().0 as u64;
        write_lease(&lease_path, "ipc-lease-v1", &lease_key, now, 120);
        let health_ok = client.check_health().await.unwrap();
        assert!(health_ok.ready);
        assert_eq!(
            health_ok.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Ready)
        );

        // Lease expirado
        let expired_issued_at = now.saturating_sub(600);
        write_lease(
            &lease_path,
            "ipc-lease-v1",
            &lease_key,
            expired_issued_at,
            10,
        );
        let health_expired = client.check_health().await.unwrap();
        assert!(!health_expired.ready);
        assert_eq!(
            health_expired.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Unavailable)
        );

        trigger.trigger();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_json_line_rejects_duplicate_json_key_fail_closed() {
        let duplicate_payload = r#"{"command":"health","command":"health"}"#;
        let err = decode_json_line::<SidecarIpcRequest>(duplicate_payload)
            .expect_err("chave JSON duplicada em SidecarIpcRequest deve falhar fechado");
        assert!(
            matches!(
                err,
                arkhe_safety_protocol::ProtocolError::DuplicateJsonKey(ref key)
                    if key == "command"
            ),
            "erro inesperado ao decodificar chave JSON duplicada: {err:?}"
        );
    }
}
