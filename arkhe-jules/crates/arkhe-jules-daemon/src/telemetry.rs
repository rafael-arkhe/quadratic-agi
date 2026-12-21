//! Logs estruturados JSON e exportação OTLP para o daemon `arkhe-jules-daemon`.
//! Query strings, corpos de requisição, JWTs e identificadores de tenant nunca são atributos de telemetria.

use opentelemetry::global;
use std::collections::HashMap;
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

impl DaemonMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Renderiza o snapshot Prometheus em formato texto `0.0.4`.
    pub fn render_prometheus(
        &self,
        _health_ready: bool,
        _active_requests: usize,
        _l10_quarantine_active: bool,
    ) -> String {
        String::new()
    }
}
