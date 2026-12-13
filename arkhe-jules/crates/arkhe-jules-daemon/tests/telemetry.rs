use arkhe_jules_daemon::telemetry::{
    capture_context, restore_parent, HTTP_SPAN_ATTRIBUTES, JSON_LOG_FIELDS,
};
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn jules_daemon_telemetry_extracts_traceparent_emits_json_logs_and_exports_spans() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let buffer = BufferWriter::default();
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(buffer.clone()),
        )
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("jules-daemon-test")));

    tracing::subscriber::with_default(subscriber, || {
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_string(),
        );
        let span = tracing::info_span!("jules.session.execute");
        restore_parent(&span, &incoming);
        let _guard = span.enter();
        tracing::info!(event = "daemon_ready", "arkhe-jules-daemon ready");
        let captured = capture_context();
        assert!(captured.contains_key("traceparent"));
    });

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let session = spans
        .iter()
        .find(|s| s.name == "jules.session.execute")
        .expect("missing jules.session.execute span");
    assert_eq!(
        session.span_context.trace_id().to_string(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(session.parent_span_id.to_string(), "0123456789abcdef");

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(logs.lines().next().unwrap()).expect("valid JSON log");
    for field in JSON_LOG_FIELDS {
        assert!(parsed.get(*field).is_some(), "missing JSON field {field}");
    }
    assert_eq!(
        HTTP_SPAN_ATTRIBUTES,
        &[
            "otel.name",
            "otel.kind",
            "http.request.method",
            "http.route",
            "http.response.status_code",
            "otel.status_code",
        ]
    );
    provider.shutdown().unwrap();
}
