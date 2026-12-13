//! Non-blocking OpenTelemetry OTLP metrics and trace instrumentation for the TCP-only
//! mTLS `arkhe-evidence-service` daemon.
//!
//! Pushes OTLP metrics and spans outbound to the OpenTelemetry Collector without opening
//! any additional HTTP scrape port.

use opentelemetry::{global, trace::TracerProvider, KeyValue};
use opentelemetry_sdk::{
    metrics::{PeriodicReader, SdkMeterProvider},
    propagation::TraceContextPropagator,
    trace::{BatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider},
    Resource,
};
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

pub const SLO_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

pub struct TelemetryGuard {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
}

impl TelemetryGuard {
    pub fn shutdown(self) {
        if let Some(provider) = self.meter_provider {
            let _ = provider.shutdown();
        }
        if let Some(provider) = self.tracer_provider {
            let _ = provider.shutdown();
        }
    }
}

fn resolve_otlp_endpoint(specific_var: &str, suffix: &str) -> Option<String> {
    if let Ok(val) = std::env::var(specific_var) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(base) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        let trimmed = base.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(format!("{trimmed}{suffix}"));
        }
    }
    None
}

/// Initializes non-blocking OTLP trace and metrics exporters from standard `OTEL_*`
/// environment variables. Returns `Ok(None)` when no OTLP endpoint is configured.
pub fn init_from_env() -> Result<Option<TelemetryGuard>, String> {
    let service = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "arkhe-evidence-service".to_string());
    let resource = Resource::builder()
        .with_service_name(service.clone())
        .build();

    let traces_endpoint = resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces");
    let metrics_endpoint =
        resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics");

    let meter_provider = if let Some(endpoint) = metrics_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let reader = PeriodicReader::builder(metric_exporter)
            .with_interval(Duration::from_secs(10))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader)
            .with_resource(resource.clone())
            .build();
        global::set_meter_provider(provider.clone());
        Some(provider)
    } else {
        None
    };

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(false)
        .with_span_list(false);

    let tracer_provider = if let Some(endpoint) = traces_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint)
            .with_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let batch_config = BatchConfigBuilder::default()
            .with_max_queue_size(2048)
            .with_max_export_batch_size(512)
            .build();
        let processor = BatchSpanProcessor::builder(exporter)
            .with_batch_config(batch_config)
            .build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .with_resource(resource)
            .build();
        let tracer = provider.tracer(service);
        global::set_tracer_provider(provider.clone());
        global::set_text_map_propagator(TraceContextPropagator::new());
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .try_init();
        Some(provider)
    } else {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .try_init();
        None
    };

    if tracer_provider.is_some() || meter_provider.is_some() {
        Ok(Some(TelemetryGuard {
            tracer_provider,
            meter_provider,
        }))
    } else {
        Ok(None)
    }
}

/// Records normalized low-cardinality TCP/mTLS RPC metrics (`rpc.server.duration` and
/// `rpc.server.request.errors`). Never includes client SPIFFE IDs, payloads, or tenant IDs.
pub fn record_rpc(method: &'static str, ok: bool, duration_secs: f64) {
    let meter = global::meter("arkhe-evidence-service");
    let status = if ok { "ok" } else { "error" };
    let attrs = [
        KeyValue::new("rpc.system", "mtls-json-rpc"),
        KeyValue::new("rpc.method", method),
        KeyValue::new("rpc.status", status),
    ];
    let duration = meter
        .f64_histogram("rpc.server.duration")
        .with_unit("s")
        .with_boundaries(SLO_LATENCY_BUCKETS.to_vec())
        .with_description("TCP mTLS RPC request duration in seconds")
        .build();
    duration.record(duration_secs, &attrs);
    if !ok {
        let errors = meter
            .u64_counter("rpc.server.request.errors")
            .with_description("Total failed TCP mTLS RPC requests")
            .build();
        errors.add(1, &attrs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn recording_rpc_metrics_without_collector_is_non_blocking() {
        let start = Instant::now();
        record_rpc("append", true, 0.012);
        record_rpc("append", false, 0.050);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
