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

#[tokio::test]
async fn jules_daemon_exposes_loopback_prometheus_metrics_and_propagates_traceparent() {
    use arkhe_jules_core::{
        ContentHash, DaemonRequest, DaemonResponse, LoopbackMetricsBind, RunSessionRequest,
        Timestamp,
    };
    use arkhe_jules_daemon::{
        bind_restricted_unix_listener, read_frame, run_unix_server_with_shutdown, write_frame,
        AsyncSqliteJournal, CreatedSession, DaemonService, ExecutedSession, PeerAuthPolicy,
        RemoteSessionStatus, SessionExecutionError, SessionExecutor, UnixSafetyPlaneClient,
        DEFAULT_SAFETY_PLANE_TIMEOUT,
    };
    use arkhe_jules_kernel::{DispatchPermit, SignerRole, TrustRootKeyEntry, TrustRootManifest};
    use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
    use arkhe_jules_safety_sidecar::{
        bind_loopback_metrics_listener, bind_sidecar_unix_listener, default_model_weights_hash,
        derive_evm_proof_hash, run_sidecar_unix_server_with_shutdown, serve_loopback_metrics,
        PeerAuthPolicy as SidecarPeerAuthPolicy, SafetyEpochLease, SafetyEpochLeaseVerifier,
        SafetyPlaneSidecar, SharedMemoryLeaseBus, ShutdownToken, DEFAULT_MAX_CLOCK_SKEW_SECS,
        SAFETY_EPOCH_LEASE_VERSION,
    };
    use arkhe_jules_worker::{
        JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
    };
    use async_trait::async_trait;
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
    use std::process::Command;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixStream};
    use tracing::Instrument;

    // 1. Contrato fail-closed CG-7: binário do daemon deve rejeitar --metrics-bind não-loopback.
    let non_loopback_output = Command::new(env!("CARGO_BIN_EXE_arkhe-jules-daemon"))
        .arg("--metrics-bind")
        .arg("0.0.0.0:9198")
        .output()
        .expect("executar arkhe-jules-daemon com --metrics-bind não-loopback");
    assert!(
        !non_loopback_output.status.success(),
        "daemon deve falhar fechado para --metrics-bind não-loopback (0.0.0.0)"
    );
    let combined_err = format!(
        "{}{}",
        String::from_utf8_lossy(&non_loopback_output.stdout),
        String::from_utf8_lossy(&non_loopback_output.stderr)
    );
    assert!(
        combined_err.contains("FAIL_CLOSED") || combined_err.contains("loopback"),
        "mensagem de erro deve indicar rejeição fail-closed de loopback, obtido: {combined_err}"
    );

    // 2. Configura sidecar real + daemon real conectados por Unix socket + /metrics em loopback.
    struct LocalTestSigner {
        key: SigningKey,
    }
    #[async_trait]
    impl WorkerSigner for LocalTestSigner {
        fn key_version(&self) -> &str {
            "kms-test-v1"
        }
        async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
            Ok(self.key.verifying_key())
        }
        async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
            Ok(SignedDigest {
                signature: self.key.sign(digest).to_bytes().to_vec(),
                key_version: "kms-test-v1".into(),
            })
        }
    }

    struct LocalTestExecutor;
    #[async_trait]
    impl SessionExecutor for LocalTestExecutor {
        async fn create_session(
            &self,
            _permit: &DispatchPermit,
            _prompt: &str,
            _repo: &str,
            _branch: &str,
        ) -> Result<CreatedSession, SessionExecutionError> {
            Ok(CreatedSession {
                session_name: "sessions/obs-test-1".into(),
                session_url: Some("https://jules.example/sessions/obs-test-1".into()),
            })
        }
        async fn wait_for_completion(
            &self,
            session_name: &str,
        ) -> Result<ExecutedSession, SessionExecutionError> {
            Ok(ExecutedSession {
                session_name: session_name.to_string(),
                plan: "Observability test plan".into(),
                diff: "diff --git a/README.md b/README.md\n+obs\n".into(),
                diff_source: "mock".into(),
                tests: vec![JulesTestResult {
                    command: "cargo test".into(),
                    stdout: "ok".into(),
                    stderr: String::new(),
                    exit_code: 0,
                }],
                vm_attestation: None,
                completed_at: Timestamp::now(),
            })
        }
        async fn poll_session(
            &self,
            session_name: &str,
        ) -> Result<RemoteSessionStatus, SessionExecutionError> {
            Ok(RemoteSessionStatus::Completed(
                self.wait_for_completion(session_name).await?,
            ))
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "arkhe-daemon-obs-test-{}-{}",
        std::process::id(),
        Timestamp::now().0
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let lease_path = dir.join("lease.json");
    let lease_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let now = Timestamp::now().0 as u64;
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 100,
        juno_block_time_secs: now,
        juno_block_hash: "juno_hash_daemon_obs".into(),
        evm_proof_hash: hex::encode(derive_evm_proof_hash(100, now, "juno_hash_daemon_obs")),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now,
        ttl_secs: 120,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with("obs-lease-v1", &lease_key);
    SharedMemoryLeaseBus::new(&lease_path)
        .write_lease(&lease)
        .unwrap();

    let sidecar_key = SigningKey::from_bytes(&[0x32u8; 32]);
    let sidecar = Arc::new(SafetyPlaneSidecar::new(
        "safety-plane-obs-v1",
        sidecar_key.clone(),
        PinnedSemanticClassifier::load_default().unwrap(),
        60,
        Arc::new(
            SafetyEpochLeaseVerifier::with_single_key("obs-lease-v1", lease_key.verifying_key())
                .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
        ),
    ));
    let sidecar_sock = dir.join("sidecar.sock");
    let sidecar_listener = bind_sidecar_unix_listener(&sidecar_sock).unwrap();
    let (sidecar_trigger, sidecar_shutdown) = ShutdownToken::pair();
    let sidecar_task = tokio::spawn(run_sidecar_unix_server_with_shutdown(
        sidecar_listener,
        Arc::clone(&sidecar),
        Arc::new(SidecarPeerAuthPolicy::current_process_uid().unwrap()),
        sidecar_shutdown,
        Duration::from_secs(2),
    ));

    let root_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let worker_key = SigningKey::from_bytes(&[0x34u8; 32]);
    let manifest = TrustRootManifest::sign_with_workload_id(
        1,
        Timestamp::now(),
        vec![
            TrustRootKeyEntry {
                key_id: JULES_MODULE_ID.into(),
                role: SignerRole::Worker,
                verifying_key_hex: hex::encode(worker_key.verifying_key().as_bytes()),
                kms_key_version: Some("kms-test-v1".into()),
            },
            TrustRootKeyEntry {
                key_id: "safety-plane-obs-v1".into(),
                role: SignerRole::SafetyPlane,
                verifying_key_hex: hex::encode(sidecar_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
        ],
        default_model_weights_hash(),
        sidecar.workload_id(),
        &root_key,
    )
    .unwrap();

    let journal = Arc::new(AsyncSqliteJournal::open(&dir.join("journal.db")).unwrap());
    let safety_client = Arc::new(
        UnixSafetyPlaneClient::new(&sidecar_sock, DEFAULT_SAFETY_PLANE_TIMEOUT)
            .with_expected_workload_id(sidecar.workload_id())
            .unwrap(),
    );
    let service = Arc::new(
        DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            ContentHash::hash(b"obs-policy-v1"),
            journal,
            Arc::new(LocalTestSigner { key: worker_key }),
            Arc::new(LocalTestExecutor),
            Some(safety_client),
        )
        .await
        .unwrap(),
    );

    let daemon_sock = dir.join("daemon.sock");
    let daemon_listener = bind_restricted_unix_listener(&daemon_sock).unwrap();
    let (daemon_shutdown_tx, daemon_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon_task = tokio::spawn(run_unix_server_with_shutdown(
        daemon_listener,
        Arc::clone(&service),
        Arc::new(PeerAuthPolicy::current_process_uid().unwrap()),
        async move {
            let _ = daemon_shutdown_rx.await;
        },
        Duration::from_secs(2),
    ));

    let metrics_bind = LoopbackMetricsBind::parse("127.0.0.1:0").unwrap();
    let metrics_listener = bind_loopback_metrics_listener(metrics_bind).unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let (metrics_shutdown_tx, metrics_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let metrics_service = Arc::clone(&service);
    let metrics_task = tokio::spawn(serve_loopback_metrics(
        metrics_listener,
        move || metrics_service.render_prometheus_metrics(),
        async move {
            let _ = metrics_shutdown_rx.await;
        },
    ));

    // Instala propagador W3C e tracer provider em memória para gerar traceparent válido.
    global::set_text_map_propagator(TraceContextPropagator::new());
    let provider = SdkTracerProvider::builder().build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("daemon-obs-test")));

    let run_with_trace = async {
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        );
        let span = tracing::info_span!("daemon.obs.test");
        restore_parent(&span, &incoming);

        // Executa uma sessão via IPC + uma chamada Health via IPC.
        let _resp = service
            .handle_run_session(RunSessionRequest {
                repo: "owner/repo".into(),
                branch: "main".into(),
                prompt: "Add unit tests for observability".into(),
                idempotency_key: Some("obs-idem-1".into()),
                approvals: vec![],
            })
            .instrument(span)
            .await;

        let mut stream = UnixStream::connect(&daemon_sock).await.unwrap();
        let req_bytes = serde_json::to_vec(&DaemonRequest::Health).unwrap();
        write_frame(&mut stream, &req_bytes, 64 * 1024)
            .await
            .unwrap();
        let resp_bytes = read_frame(&mut stream, 64 * 1024).await.unwrap();
        let resp: DaemonResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(matches!(resp, DaemonResponse::Health(_)));
    };
    tracing::subscriber::with_default(subscriber, || {
        futures_block_in_place_disabled_check();
    });
    // Executa com subscriber padrão instalado na task atual via tracing::instrument::WithSubscriber.
    use tracing::instrument::WithSubscriber;
    let subscriber2 = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("daemon-obs-test-2")));
    run_with_trace.with_subscriber(subscriber2).await;

    // 3. Consulta GET /metrics em loopback e valida métricas reais Prometheus.
    let mut http_stream =
        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(metrics_addr))
            .await
            .expect("conectar ao endpoint loopback /metrics")
            .unwrap();
    http_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_http = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        http_stream.read_to_string(&mut raw_http),
    )
    .await
    .expect("ler resposta HTTP de /metrics")
    .unwrap();
    assert!(
        raw_http.starts_with("HTTP/1.1 200 OK\r\n"),
        "esperado HTTP 200 OK em GET /metrics, obtido: {raw_http}"
    );
    assert!(
        raw_http.contains("arkhe_jules_daemon_ipc_requests_total"),
        "métrica de requisições IPC ausente em /metrics: {raw_http}"
    );
    assert!(
        raw_http.contains("arkhe_jules_daemon_sessions_total"),
        "métrica de sessões ausente em /metrics: {raw_http}"
    );
    assert!(
        raw_http.contains("arkhe_jules_daemon_safety_plane_evaluations_total"),
        "métrica de avaliações do plano de segurança ausente em /metrics: {raw_http}"
    );
    assert!(
        raw_http.contains("arkhe_jules_daemon_safety_plane_evaluation_duration_seconds_count 1"),
        "histograma de latência de avaliação do plano de segurança deve registrar >=1 avaliação: {raw_http}"
    );
    assert!(
        raw_http.contains("arkhe_jules_daemon_health_ready 1"),
        "gauge de prontidão de saúde ausente em /metrics: {raw_http}"
    );

    // 4. Verifica que o traceparent do daemon foi propagado ao sidecar via IPC.
    let sidecar_metrics = sidecar.render_prometheus_metrics();
    assert!(
        sidecar_metrics.contains("arkhe_safety_sidecar_traceparent_propagated_total 1"),
        "sidecar deve contabilizar traceparent propagado pelo daemon via IPC, obtido: {sidecar_metrics}"
    );

    let _ = metrics_shutdown_tx.send(());
    let _ = daemon_shutdown_tx.send(());
    sidecar_trigger.trigger();
    let _ = metrics_task.await;
    let _ = daemon_task.await;
    let _ = sidecar_task.await;
    let _ = provider.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

fn futures_block_in_place_disabled_check() {}
