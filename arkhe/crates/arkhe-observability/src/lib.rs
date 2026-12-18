#![forbid(unsafe_code)]
//! Shared Prometheus metrics exposition and low-cardinality HTTP/TCP instrumentation
//! for Arkhe runtime services.
//!
//! Guardrails:
//! - Metric labels never include query strings, tenant identifiers, JWTs, wallet
//!   addresses, or raw unmatched URL paths.
//! - Route labels always use Axum's `MatchedPath` template with `"unmatched"` fallback.
//! - HTTP methods are normalized to RFC verbs with `"_OTHER"` fallback.

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::thread::JoinHandle;
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Standard latency histogram buckets (in seconds) shared across all Arkhe services.
pub const STANDARD_HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Canonical Prometheus text exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Initializes and returns the process-wide Prometheus recorder handle.
///
/// Safe to call multiple times from different routers or services in the same process.
pub fn prometheus_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("http_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid http_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("axum_http_requests_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid axum_http_requests_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("arkhe_evidence_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid arkhe_evidence_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("omninode_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid omninode_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("hyperspace_message_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid hyperspace_message_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("rpc_server_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid rpc_server_duration_seconds buckets")
            .install_recorder()
            .expect("metrics recorder installation failed");

        metrics::describe_counter!(
            "http_requests_total",
            "Total HTTP requests served, labeled by service, method, matched path, and status code."
        );
        metrics::describe_histogram!(
            "http_request_duration_seconds",
            "HTTP request latency in seconds, labeled by service, method, matched path, and status code."
        );
        metrics::describe_counter!(
            "rpc_requests_total",
            "Total RPC/IPC/P2P requests served, labeled by service, rpc_method, and rpc_status."
        );
        metrics::describe_histogram!(
            "rpc_server_duration_seconds",
            "RPC/IPC/P2P server request latency in seconds, labeled by service, rpc_method, and rpc_status."
        );
        handle
    })
}

/// Renders the current Prometheus text exposition payload from the shared recorder.
pub fn render_metrics() -> String {
    let handle = prometheus_handle();
    handle.run_upkeep();
    handle.render()
}

/// Normalizes an HTTP method string into a bounded low-cardinality label.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

/// Constant-time verification of an `Authorization: Bearer <token>` header value.
pub fn verify_bearer_header(auth_header: Option<&str>, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(header_val) = auth_header else {
        return false;
    };
    let Some(provided) = header_val.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Records an HTTP request counter and duration histogram sample directly.
pub fn record_http_request(
    service: &'static str,
    method: &str,
    matched_path: Option<&str>,
    status_code: u16,
    duration: Duration,
) {
    let _ = prometheus_handle();
    let method_label = normalize_http_method(method);
    let path_label = matched_path.unwrap_or("unmatched").to_string();
    let status_label = status_code.to_string();

    metrics::counter!(
        "http_requests_total",
        "service" => service,
        "method" => method_label,
        "path" => path_label.clone(),
        "status" => status_label.clone(),
    )
    .increment(1);

    metrics::histogram!(
        "http_request_duration_seconds",
        "service" => service,
        "method" => method_label,
        "path" => path_label,
        "status" => status_label,
    )
    .record(duration.as_secs_f64());
}

/// Records a canonical RPC/IPC/P2P request counter and duration histogram sample
/// with bounded low-cardinality labels (`service`, `rpc_method`, `rpc_status`).
pub fn record_rpc_request(
    service: &'static str,
    rpc_method: &'static str,
    rpc_status: &'static str,
    duration: Duration,
) {
    let _ = prometheus_handle();
    let normalized_status = match rpc_status {
        "ok" => "ok",
        _ => "error",
    };

    metrics::counter!(
        "rpc_requests_total",
        "service" => service,
        "rpc_method" => rpc_method,
        "rpc_status" => normalized_status,
    )
    .increment(1);

    metrics::histogram!(
        "rpc_server_duration_seconds",
        "service" => service,
        "rpc_method" => rpc_method,
        "rpc_status" => normalized_status,
    )
    .record(duration.as_secs_f64());
}

/// Handle to a background synchronous loopback HTTP `/metrics` listener.
pub struct SyncMetricsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SyncMetricsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SyncMetricsServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a lightweight synchronous HTTP `/metrics` listener for TCP/non-Axum services.
///
/// Serves `GET /metrics` with Prometheus text exposition and returns `404` for other paths.
pub fn spawn_sync_metrics_server(
    bind_addr: &str,
    service: &'static str,
) -> std::io::Result<SyncMetricsServerHandle> {
    let _ = prometheus_handle();
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let join = std::thread::Builder::new()
        .name(format!("{service}-metrics"))
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let start = std::time::Instant::now();
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req_line = String::from_utf8_lossy(&buf[..n]);
                        let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let raw_path = parts.next().unwrap_or("");
                        let path_only = raw_path.split('?').next().unwrap_or("");

                        if method == "GET" && path_only == "/metrics" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/metrics"),
                                200,
                                start.elapsed(),
                            );
                            let body = render_metrics();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else if method == "GET" && path_only == "/health" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/health"),
                                200,
                                start.elapsed(),
                            );
                            let body = "ok\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            record_http_request(service, method, None, 404, start.elapsed());
                            let body = "not found\n";
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                }
            }
        })?;

    Ok(SyncMetricsServerHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

/// Atomically updates a heartbeat timestamp file for `arkhe-health-agent` probes.
pub fn touch_heartbeat_file(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = format!("{now}\n");
    let tmp = path.with_extension("heartbeat.tmp");
    if std::fs::write(&tmp, &payload).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return Ok(());
    }
    std::fs::write(path, payload)
}

/// Spawns a synchronous HTTP `/metrics` listener strictly bound to a loopback address.
pub fn spawn_loopback_sync_metrics_server(
    bind_addr: &str,
    service: &'static str,
) -> std::io::Result<SyncMetricsServerHandle> {
    let addr: SocketAddr = bind_addr.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid loopback metrics address `{bind_addr}`: {e}"),
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("metrics address must be loopback, got `{addr}`"),
        ));
    }
    spawn_sync_metrics_server(&addr.to_string(), service)
}

#[cfg(feature = "axum")]
pub mod axum_metrics {
    use super::*;
    use axum::{
        extract::{MatchedPath, Request},
        http::{header, HeaderMap, StatusCode},
        middleware::{self, Next},
        response::{IntoResponse, Response},
        routing::get,
        Router,
    };
    use std::time::Instant;

    /// Axum middleware that records `http_requests_total` and `http_request_duration_seconds`
    /// using low-cardinality matched route templates (`unmatched` fallback).
    pub async fn track_http_metrics(
        service: &'static str,
        request: Request,
        next: Next,
    ) -> Response {
        let method = normalize_http_method(request.method().as_str());
        let matched_path = request
            .extensions()
            .get::<MatchedPath>()
            .map(|p| p.as_str().to_string());
        let start = Instant::now();
        let response = next.run(request).await;
        record_http_request(
            service,
            method,
            matched_path.as_deref(),
            response.status().as_u16(),
            start.elapsed(),
        );
        response
    }

    /// Serves the shared Prometheus text exposition format.
    pub async fn metrics_handler() -> Response {
        (
            [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
            render_metrics(),
        )
            .into_response()
    }

    /// Serves the shared Prometheus text exposition format, enforcing Bearer token auth
    /// when `expected_token` is `Some(...)`.
    pub async fn metrics_handler_with_bearer(
        headers: HeaderMap,
        expected_token: Option<Arc<String>>,
    ) -> Response {
        if let Some(expected) = expected_token.as_deref() {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_bearer_header(auth, expected) {
                return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
            }
        }
        metrics_handler().await
    }

    /// Attaches HTTP request counter and latency histogram middleware to a router
    /// without registering a `/metrics` route (useful for sub-routers merged into a parent).
    pub fn apply_http_metrics_layer<S>(router: Router<S>, service: &'static str) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let _ = prometheus_handle();
        router.layer(middleware::from_fn(move |req: Request, next: Next| async move {
            track_http_metrics(service, req, next).await
        }))
    }

    /// Registers `GET /metrics` and attaches low-cardinality HTTP metrics middleware.
    pub fn instrument_router<S>(router: Router<S>, service: &'static str) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_router_at(router, "/metrics", service, None)
    }

    /// Registers `GET /metrics` with optional Bearer token authentication and attaches
    /// low-cardinality HTTP metrics middleware.
    pub fn instrument_router_with_bearer<S>(
        router: Router<S>,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_router_at(router, "/metrics", service, bearer_token)
    }

    /// Registers a metrics endpoint at a custom path (e.g. `/v1/governed/metrics`)
    /// with optional Bearer token authentication and attaches HTTP metrics middleware.
    pub fn instrument_router_at<S>(
        router: Router<S>,
        metrics_path: &str,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let _ = prometheus_handle();
        let token = bearer_token.map(Arc::new);
        let instrumented = router.route(
            metrics_path,
            get(move |headers: HeaderMap| {
                let token = token.clone();
                async move { metrics_handler_with_bearer(headers, token).await }
            }),
        );
        apply_http_metrics_layer(instrumented, service)
    }
}

#[cfg(feature = "axum")]
pub use axum_metrics::{
    apply_http_metrics_layer, instrument_router, instrument_router_at,
    instrument_router_with_bearer, metrics_handler, metrics_handler_with_bearer,
    track_http_metrics,
};

#[cfg(feature = "tokio-server")]
pub mod tokio_server {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    /// Spawns a Tokio background task serving `GET /metrics` on `bind_addr`.
    pub async fn spawn_metrics_http_server(
        bind_addr: SocketAddr,
        service: &'static str,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let _ = prometheus_handle();
        let listener = TokioTcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let start = std::time::Instant::now();
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_path = parts.next().unwrap_or("");
                    let path_only = raw_path.split('?').next().unwrap_or("");

                    if method == "GET" && path_only == "/metrics" {
                        record_http_request(service, "GET", Some("/metrics"), 200, start.elapsed());
                        let body = render_metrics();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "GET" && path_only == "/health" {
                        record_http_request(service, "GET", Some("/health"), 200, start.elapsed());
                        let body = "ok\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        record_http_request(service, method, None, 404, start.elapsed());
                        let body = "not found\n";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        Ok((local_addr, task))
    }
}

#[cfg(feature = "tokio-server")]
pub use tokio_server::spawn_metrics_http_server;

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn emits_standard_counters_histograms_and_blocks_pii_labels() {
        let app = instrument_router(
            Router::new().route("/v1/items/{id}", get(|| async { "ok" })),
            "test-obs-svc",
        );

        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/items/secret-wallet-123?jwt=secret-jwt&tenant=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let unmatched = app
            .clone()
            .oneshot(
                Request::get("/unknown/sensitive-raw-path")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unmatched.status(), axum::http::StatusCode::NOT_FOUND);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), axum::http::StatusCode::OK);
        let body = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();

        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
        assert!(body.contains("service=\"test-obs-svc\""));
        assert!(body.contains("path=\"/v1/items/{id}\""));
        assert!(body.contains("path=\"unmatched\""));
        for forbidden in [
            "secret-wallet-123",
            "secret-jwt",
            "acme",
            "sensitive-raw-path",
        ] {
            assert!(!body.contains(forbidden), "metrics leaked {forbidden}");
        }
    }

    #[tokio::test]
    async fn bearer_protected_metrics_enforces_token() {
        let app = instrument_router_with_bearer(
            Router::new().route("/health", get(|| async { "ok" })),
            "test-bearer-svc",
            Some("super-secret-metrics-token".to_string()),
        );

        let unauth = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), axum::http::StatusCode::UNAUTHORIZED);

        let auth = app
            .oneshot(
                Request::get("/metrics")
                    .header("authorization", "Bearer super-secret-metrics-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn sync_metrics_server_serves_prometheus_text() {
        let handle = spawn_sync_metrics_server("127.0.0.1:0", "test-sync-svc").unwrap();
        let addr = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("http_requests_total"));
        assert!(resp.contains("http_request_duration_seconds_bucket"));
        handle.shutdown();
    }

    #[test]
    fn records_rpc_counters_and_250ms_bucket_histograms() {
        record_rpc_request(
            "test-rpc-svc",
            "route_inference",
            "ok",
            Duration::from_millis(42),
        );
        record_rpc_request(
            "test-rpc-svc",
            "route_inference",
            "error",
            Duration::from_millis(310),
        );
        let body = render_metrics();
        assert!(body.contains("rpc_requests_total"));
        assert!(body.contains("rpc_server_duration_seconds_bucket"));
        assert!(body.contains("service=\"test-rpc-svc\""));
        assert!(body.contains("rpc_method=\"route_inference\""));
        assert!(body.contains("rpc_status=\"ok\""));
        assert!(body.contains("rpc_status=\"error\""));
        assert!(body.contains("le=\"0.25\""));
    }
}
