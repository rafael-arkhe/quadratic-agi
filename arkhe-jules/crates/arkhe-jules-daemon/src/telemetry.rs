//! Logs estruturados JSON e exportação OTLP para o daemon `arkhe-jules-daemon` via `arkhe-telemetry`.
//! Query strings, corpos de requisição, JWTs e identificadores de tenant nunca são atributos de telemetria.

pub use arkhe_telemetry::{capture_context, init, restore_parent, TelemetryGuard};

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

/// Encerra o provedor OTLP drenando spans pendentes.
pub async fn shutdown(guard: TelemetryGuard) {
    guard.shutdown().await;
}
