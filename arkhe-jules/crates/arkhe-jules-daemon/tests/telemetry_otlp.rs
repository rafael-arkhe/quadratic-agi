//! Verifies that `arkhe-jules-daemon` exports OTLP HTTP/protobuf spans to a
//! collector and flushes pending spans cleanly on `TelemetryGuard::shutdown()`.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_exports_otlp_spans_to_local_collector_on_shutdown() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_batches = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received_batches);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n > 0 {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("POST /v1/traces") {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });

    std::env::set_var(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        format!("http://{addr}/v1/traces"),
    );
    let telemetry = arkhe_telemetry::init("arkhe-jules-daemon-test", "info")
        .await
        .expect("telemetry init");

    {
        let span = tracing::info_span!("jules.daemon.session", session_id = "test-001");
        let _entered = span.enter();
        tracing::info!("sessão de teste registrada");
    }

    telemetry.shutdown().await;
    std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");

    assert!(
        received_batches.load(Ordering::SeqCst) >= 1,
        "expected at least one OTLP protobuf trace batch exported on shutdown"
    );
    server.abort();
}
