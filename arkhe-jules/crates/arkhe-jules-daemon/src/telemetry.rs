//! Logs estruturados JSON e exportação OTLP para o daemon `arkhe-jules-daemon`.
//! Query strings, corpos de requisição, JWTs e identificadores de tenant nunca são atributos de telemetria.

use arkhe_jules_core::DaemonResponse;
use opentelemetry::global;
use std::collections::HashMap;
use std::fmt::Write as FmtWrite;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Campos canônicos exigidos nos logs estruturados JSON da plataforma Arkhe.
pub const JSON_LOG_FIELDS: &[&str] = &["timestamp", "level", "fields", "target"];

/// Atributos HTTP canônicos de baixa cardinalidade definidos no contrato da plataforma Arkhe.
pub const HTTP_SPAN_ATTRIBUTES: &[&str] = &[
    "otel.name",
    "otel.kind",
    "http.request.method",
    "http.route",
    "http.response.status_code",
    "otel.status_code",
];

/// Inicializa o subscriber compartilhado (`arkhe_telemetry`) de logs JSON e, quando
/// `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` estiver configurado e não vazio,
/// inicializa também o exportador OTLP HTTP/protobuf com propagação W3C `traceparent`.
pub async fn init(
    default_service: &str,
    default_filter: &str,
) -> Result<arkhe_telemetry::TelemetryGuard, String> {
    arkhe_telemetry::init(default_service, default_filter)
        .await
        .map_err(|e| e.to_string())
}

/// Encerra o provedor OTLP compartilhado drenando spans pendentes.
pub async fn shutdown(guard: arkhe_telemetry::TelemetryGuard) {
    guard.shutdown().await;
}

/// Captura apenas metadados W3C permitidos (`traceparent` e `tracestate`, <= 512 bytes).
pub fn capture_context() -> HashMap<String, String> {
    let mut context = HashMap::new();
    global::get_text_map_propagator(|p| {
        p.inject_context(&tracing::Span::current().context(), &mut context)
    });
    context.retain(|k, v| matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512);
    context
}

/// Restaura o contexto pai W3C em um span `tracing` a partir de um mapa de cabeçalhos.
pub fn restore_parent(span: &tracing::Span, context: &HashMap<String, String>) {
    let parent = global::get_text_map_propagator(|p| p.extract(context));
    let _ = span.set_parent(parent);
}

/// Métricas operacionais Prometheus do `arkhe-jules-daemon` (baixa cardinalidade).
#[derive(Debug, Default)]
pub struct DaemonMetrics {
    pub(crate) ipc_run_session_ok: std::sync::atomic::AtomicU64,
    pub(crate) ipc_run_session_error: std::sync::atomic::AtomicU64,
    pub(crate) ipc_reconcile_ok: std::sync::atomic::AtomicU64,
    pub(crate) ipc_reconcile_error: std::sync::atomic::AtomicU64,
    pub(crate) ipc_promote_ok: std::sync::atomic::AtomicU64,
    pub(crate) ipc_promote_error: std::sync::atomic::AtomicU64,
    pub(crate) ipc_health_ok: std::sync::atomic::AtomicU64,
    pub(crate) ipc_health_error: std::sync::atomic::AtomicU64,
    pub(crate) ipc_invalid_error: std::sync::atomic::AtomicU64,
    pub(crate) sessions_completed: std::sync::atomic::AtomicU64,
    pub(crate) sessions_awaiting_review: std::sync::atomic::AtomicU64,
    pub(crate) sessions_rejected: std::sync::atomic::AtomicU64,
    pub(crate) sessions_error: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_cleared: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_rejected: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_error: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_duration_sum_micros: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_duration_count: std::sync::atomic::AtomicU64,
    pub(crate) safety_eval_duration_buckets: [std::sync::atomic::AtomicU64; 10],
    pub(crate) l10_quarantine_blocks: std::sync::atomic::AtomicU64,
}

const DAEMON_HISTOGRAM_BUCKETS_SECS: [f64; 10] =
    [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5];

impl DaemonMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_ipc_request(&self, command: &str, ok: bool) {
        match (command, ok) {
            ("run_session", true) => {
                self.ipc_run_session_ok.fetch_add(1, Ordering::Relaxed);
            }
            ("run_session", false) => {
                self.ipc_run_session_error.fetch_add(1, Ordering::Relaxed);
            }
            ("reconcile", true) => {
                self.ipc_reconcile_ok.fetch_add(1, Ordering::Relaxed);
            }
            ("reconcile", false) => {
                self.ipc_reconcile_error.fetch_add(1, Ordering::Relaxed);
            }
            ("promote", true) => {
                self.ipc_promote_ok.fetch_add(1, Ordering::Relaxed);
            }
            ("promote", false) => {
                self.ipc_promote_error.fetch_add(1, Ordering::Relaxed);
            }
            ("health", true) => {
                self.ipc_health_ok.fetch_add(1, Ordering::Relaxed);
            }
            ("health", false) => {
                self.ipc_health_error.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.ipc_invalid_error.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_session_response(&self, resp: &DaemonResponse) {
        match resp {
            DaemonResponse::Ok(res) => {
                if res.lifecycle_status.as_deref() == Some("awaiting_review")
                    || res.review_decision.eq_ignore_ascii_case("awaiting_review")
                {
                    self.sessions_awaiting_review
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sessions_completed.fetch_add(1, Ordering::Relaxed);
                }
            }
            DaemonResponse::Error { code, .. } => {
                if code.contains("rejected")
                    || code.contains("REJECTED")
                    || code.contains("quarantined")
                {
                    self.sessions_rejected.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sessions_error.fetch_add(1, Ordering::Relaxed);
                }
            }
            DaemonResponse::Reconciled { .. } | DaemonResponse::Health(_) => {}
        }
    }

    pub fn record_safety_eval(&self, outcome: &str, duration: Duration) {
        match outcome {
            "cleared" => {
                self.safety_eval_cleared.fetch_add(1, Ordering::Relaxed);
            }
            "rejected" => {
                self.safety_eval_rejected.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.safety_eval_error.fetch_add(1, Ordering::Relaxed);
            }
        }
        let secs = duration.as_secs_f64();
        let micros = duration.as_micros().min(u64::MAX as u128) as u64;
        self.safety_eval_duration_sum_micros
            .fetch_add(micros, Ordering::Relaxed);
        self.safety_eval_duration_count
            .fetch_add(1, Ordering::Relaxed);
        for (idx, bound) in DAEMON_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            if secs <= *bound {
                self.safety_eval_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_l10_quarantine_block(&self) {
        self.l10_quarantine_blocks.fetch_add(1, Ordering::Relaxed);
    }

    /// Renderiza o snapshot Prometheus em formato texto `0.0.4`.
    pub fn render_prometheus(
        &self,
        health_ready: bool,
        active_requests: usize,
        l10_quarantine_active: bool,
    ) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_ipc_requests_total Total de requisições IPC processadas pelo arkhe-jules-daemon."
        );
        let _ = writeln!(out, "# TYPE arkhe_jules_daemon_ipc_requests_total counter");
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"run_session\",outcome=\"ok\"}} {}",
            self.ipc_run_session_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"run_session\",outcome=\"error\"}} {}",
            self.ipc_run_session_error.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"reconcile\",outcome=\"ok\"}} {}",
            self.ipc_reconcile_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"reconcile\",outcome=\"error\"}} {}",
            self.ipc_reconcile_error.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"promote\",outcome=\"ok\"}} {}",
            self.ipc_promote_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"promote\",outcome=\"error\"}} {}",
            self.ipc_promote_error.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"health\",outcome=\"ok\"}} {}",
            self.ipc_health_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"health\",outcome=\"error\"}} {}",
            self.ipc_health_error.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_ipc_requests_total{{command=\"invalid\",outcome=\"error\"}} {}",
            self.ipc_invalid_error.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_sessions_total Total de sessões Jules avaliadas pelo daemon por desfecho."
        );
        let _ = writeln!(out, "# TYPE arkhe_jules_daemon_sessions_total counter");
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_sessions_total{{outcome=\"completed\"}} {}",
            self.sessions_completed.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_sessions_total{{outcome=\"awaiting_review\"}} {}",
            self.sessions_awaiting_review.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_sessions_total{{outcome=\"rejected\"}} {}",
            self.sessions_rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_sessions_total{{outcome=\"error\"}} {}",
            self.sessions_error.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_safety_plane_evaluations_total Total de avaliações enviadas ao plano de segurança via IPC."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_jules_daemon_safety_plane_evaluations_total counter"
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluations_total{{outcome=\"cleared\"}} {}",
            self.safety_eval_cleared.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluations_total{{outcome=\"rejected\"}} {}",
            self.safety_eval_rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluations_total{{outcome=\"error\"}} {}",
            self.safety_eval_error.load(Ordering::Relaxed)
        );

        let count = self.safety_eval_duration_count.load(Ordering::Relaxed);
        let sum_secs =
            self.safety_eval_duration_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_safety_plane_evaluation_duration_seconds Latência das chamadas IPC ao plano de segurança."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_jules_daemon_safety_plane_evaluation_duration_seconds histogram"
        );
        for (idx, bound) in DAEMON_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            let bucket_val = self.safety_eval_duration_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "arkhe_jules_daemon_safety_plane_evaluation_duration_seconds_bucket{{le=\"{bound}\"}} {bucket_val}"
            );
        }
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluation_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluation_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_safety_plane_evaluation_duration_seconds_count {count}"
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_l10_quarantine_blocks_total Total de despachos bloqueados pela quarentena de rede L10."
        );
        let _ = writeln!(
            out,
            "# TYPE arkhe_jules_daemon_l10_quarantine_blocks_total counter"
        );
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_l10_quarantine_blocks_total {}",
            self.l10_quarantine_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_l10_quarantine_active Estado atual da quarentena de rede L10 (1=ativa, 0=inativa)."
        );
        let _ = writeln!(out, "# TYPE arkhe_jules_daemon_l10_quarantine_active gauge");
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_l10_quarantine_active {}",
            if l10_quarantine_active { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_health_ready Prontidão operacional atual do arkhe-jules-daemon (1=pronto, 0=indisponível)."
        );
        let _ = writeln!(out, "# TYPE arkhe_jules_daemon_health_ready gauge");
        let _ = writeln!(
            out,
            "arkhe_jules_daemon_health_ready {}",
            if health_ready { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP arkhe_jules_daemon_active_requests Número atual de requisições em andamento no daemon."
        );
        let _ = writeln!(out, "# TYPE arkhe_jules_daemon_active_requests gauge");
        let _ = writeln!(out, "arkhe_jules_daemon_active_requests {active_requests}");

        out
    }
}
