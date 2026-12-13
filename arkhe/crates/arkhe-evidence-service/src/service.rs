//! Remote TEE evidential service with mTLS + SPIFFE/SPIRE client authentication.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use arkhe_evidence_client::{
    extract_spiffe_ids_from_cert_der, Blake3Mmr, EvidentialError, EvidentialReceipt,
    EvidentialRecord, RpcRequest, RpcResponse, SignedCheckpoint, SpiffeIdentity, GENESIS_HASH,
};

use crate::enclave::{EnclaveSigner, MonotonicEnclaveClock};
use crate::witness::WitnessQuorumAnchor;

/// Mutual TLS + SPIFFE/SPIRE server configuration for [`TeeEvidentialService`].
#[derive(Debug, Clone)]
pub struct MtlsServerConfig {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_bundle_pem: Vec<u8>,
    pub allowed_client_spiffe_ids: Vec<SpiffeIdentity>,
    pub io_timeout: Duration,
}

struct ServiceState {
    wal_path: PathBuf,
    records: Vec<EvidentialRecord>,
    mmr: Blake3Mmr,
    latest_checkpoint: Option<SignedCheckpoint>,
}

/// Remote evidential transparency log service running inside a TEE enclave.
///
/// Owns the persistent WAL, BLAKE3 MMR, monotonic enclave clock, non-exportable
/// [`EnclaveSigner`], and remote [`WitnessQuorumAnchor`].
pub struct TeeEvidentialService {
    state: Mutex<ServiceState>,
    clock: MonotonicEnclaveClock,
    signer: Arc<dyn EnclaveSigner>,
    quorum: Arc<WitnessQuorumAnchor>,
    #[cfg(test)]
    fail_next_wal_write: AtomicBool,
}

impl TeeEvidentialService {
    pub fn open(
        wal_path: impl Into<PathBuf>,
        signer: Arc<dyn EnclaveSigner>,
        quorum: Arc<WitnessQuorumAnchor>,
    ) -> Result<Self, EvidentialError> {
        let wal_path = wal_path.into();
        let mut records = Vec::new();
        let mut mmr = Blake3Mmr::new();

        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| EvidentialError::Io(e.to_string()))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| EvidentialError::Io(e.to_string()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: EvidentialRecord = serde_json::from_str(&line)
                    .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
                mmr.push(&rec.mmr_leaf_bytes());
                records.push(rec);
            }
            EvidentialRecord::verify_slice(&records)?;
        }

        let floor = records.last().map(|r| r.timestamp).unwrap_or(0);
        let clock = MonotonicEnclaveClock::with_floor(floor);

        let latest_checkpoint = quorum.latest_checkpoint();

        Ok(Self {
            state: Mutex::new(ServiceState {
                wal_path,
                records,
                mmr,
                latest_checkpoint,
            }),
            clock,
            signer,
            quorum,
            #[cfg(test)]
            fail_next_wal_write: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    pub(crate) fn inject_next_wal_write_failure(&self) {
        self.fail_next_wal_write.store(true, Ordering::SeqCst);
    }

    pub fn handle_request(&self, req: RpcRequest) -> RpcResponse {
        match req {
            RpcRequest::Append { payload } => {
                let mut state = self.state.lock().unwrap();
                let index = state.records.len() as u64;
                let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                let timestamp = self.clock.next_timestamp();
                let record = EvidentialRecord::build(index, payload, timestamp, prev_hash);

                // Compute speculative next MMR root & inclusion proof without committing yet.
                let mut next_mmr = state.mmr.clone();
                next_mmr.push(&record.mmr_leaf_bytes());
                let tree_size = next_mmr.len();
                let mmr_root = next_mmr.root();
                let inclusion_proof = match next_mmr.inclusion_proof(index) {
                    Ok(p) => p,
                    Err(e) => return RpcResponse::Err(format!("inclusion proof error: {e}")),
                };

                let msg =
                    SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, timestamp);
                let sig = match self.signer.sign_checkpoint(&msg) {
                    Ok(s) => s,
                    Err(e) => {
                        return RpcResponse::Err(format!("ML-DSA-65 enclave sign failed: {e}"))
                    }
                };

                let unsigned_witness_cp = SignedCheckpoint {
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    latest_record_hash_hex: hex::encode(record.hash),
                    timestamp,
                    public_key_hex: self.signer.public_key_hex(),
                    signature_hex: hex::encode(sig),
                    attestation: self.signer.attestation(),
                    witness_cosignatures: Vec::new(),
                };

                let line = match serde_json::to_string(&record) {
                    Ok(l) => l,
                    Err(e) => return RpcResponse::Err(format!("serialize error: {e}")),
                };

                // Persist and sync WAL BEFORE contacting remote witnesses so a WAL write
                // failure never advances witness state ahead of durable storage.
                #[cfg(test)]
                if self.fail_next_wal_write.swap(false, Ordering::SeqCst) {
                    return RpcResponse::Err(
                        "wal write failed: injected WAL write error".to_string(),
                    );
                }

                let pre_write_len = match append_wal_line(&state.wal_path, &line) {
                    Ok(len) => len,
                    Err(e) => return RpcResponse::Err(format!("wal write failed: {e}")),
                };

                // Obtain remote witness quorum co-signatures; on quorum failure, truncate
                // the WAL back to `pre_write_len` and fail closed without mutating memory.
                let cosigned_checkpoint = match self.quorum.anchor_and_cosign(unsigned_witness_cp) {
                    Ok(cp) => cp,
                    Err(e) => {
                        let _ = rollback_wal(&state.wal_path, pre_write_len);
                        return RpcResponse::Err(format!("witness quorum failed: {e}"));
                    }
                };

                state.mmr = next_mmr;
                state.records.push(record.clone());
                state.latest_checkpoint = Some(cosigned_checkpoint.clone());

                RpcResponse::Receipt(EvidentialReceipt {
                    record,
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    inclusion_proof,
                    checkpoint: cosigned_checkpoint,
                })
            }
            RpcRequest::Len => RpcResponse::Len(self.state.lock().unwrap().records.len()),
            RpcRequest::AllRecords => {
                RpcResponse::Records(self.state.lock().unwrap().records.clone())
            }
            RpcRequest::LatestCheckpoint => {
                RpcResponse::Checkpoint(self.state.lock().unwrap().latest_checkpoint.clone())
            }
            RpcRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let state = self.state.lock().unwrap();
                match state.mmr.consistency_proof(first_size, second_size) {
                    Ok(p) => RpcResponse::ConsistencyProof(p),
                    Err(e) => RpcResponse::Err(format!(
                        "cannot prove consistency {first_size} -> {second_size}: {e}"
                    )),
                }
            }
            RpcRequest::PublicKeyHex => RpcResponse::PublicKeyHex(self.signer.public_key_hex()),
        }
    }
}

fn append_wal_line(path: &Path, line: &str) -> Result<u64, std::io::Error> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let pre_write_len = file.metadata()?.len();
    let write_res = writeln!(file, "{line}")
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    if let Err(e) = write_res {
        let _ = file.set_len(pre_write_len);
        let _ = file.sync_all();
        return Err(e);
    }
    Ok(pre_write_len)
}

fn rollback_wal(path: &Path, pre_write_len: u64) -> Result<(), std::io::Error> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(pre_write_len)?;
    file.sync_all()?;
    Ok(())
}

/// Handle to a running mTLS [`TeeEvidentialService`] listener.
pub struct MtlsServerHandle {
    local_addr: SocketAddr,
    metrics_handle: Option<arkhe_observability::SyncMetricsServerHandle>,
    stop: Arc<AtomicBool>,
}

impl MtlsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint(&self) -> String {
        self.local_addr.to_string()
    }

    /// Address of the dedicated loopback/internal Prometheus HTTP `/metrics` listener.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_handle.as_ref().map(|h| h.local_addr())
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
    }
}

impl Drop for MtlsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(metrics_handle) = self.metrics_handle.take() {
            metrics_handle.shutdown();
        }
    }
}

fn rpc_method_label(req: &RpcRequest) -> &'static str {
    match req {
        RpcRequest::Append { .. } => "append",
        RpcRequest::Len => "len",
        RpcRequest::AllRecords => "all_records",
        RpcRequest::LatestCheckpoint => "latest_checkpoint",
        RpcRequest::ConsistencyProof { .. } => "consistency_proof",
        RpcRequest::PublicKeyHex => "public_key_hex",
    }
}

/// Starts a mutual-TLS + SPIFFE-authenticated listener for [`TeeEvidentialService`]
/// along with a dedicated loopback Prometheus HTTP `/metrics` listener.
pub fn spawn_mtls_service(
    service: Arc<TeeEvidentialService>,
    bind_addr: &str,
    mtls: MtlsServerConfig,
) -> Result<MtlsServerHandle, EvidentialError> {
    let metrics_bind = std::env::var("ARKHE_EVIDENCE_METRICS_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:0".to_string());
    spawn_mtls_service_with_metrics(service, bind_addr, &metrics_bind, mtls)
}

/// Starts a mutual-TLS + SPIFFE-authenticated listener for [`TeeEvidentialService`]
/// with an explicit loopback/internal Prometheus HTTP `/metrics` bind address.
pub fn spawn_mtls_service_with_metrics(
    service: Arc<TeeEvidentialService>,
    bind_addr: &str,
    metrics_bind_addr: &str,
    mtls: MtlsServerConfig,
) -> Result<MtlsServerHandle, EvidentialError> {
    let _ = arkhe_observability::prometheus_handle();
    let metrics_handle =
        arkhe_observability::spawn_sync_metrics_server(metrics_bind_addr, "arkhe-evidence-service")
            .map_err(|e| EvidentialError::Io(format!("bind metrics {metrics_bind_addr}: {e}")))?;

    let mut client_roots = RootCertStore::empty();
    let mut ca_cursor = Cursor::new(&mtls.client_ca_bundle_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| EvidentialError::Crypto(format!("invalid client CA bundle: {e}")))?;
    if ca_certs.is_empty() {
        return Err(EvidentialError::Crypto(
            "client CA bundle contains no certificates".to_string(),
        ));
    }
    for cert in ca_certs {
        client_roots
            .add(cert)
            .map_err(|e| EvidentialError::Crypto(format!("failed to add client CA cert: {e}")))?;
    }

    let mut cert_cursor = Cursor::new(&mtls.server_cert_pem);
    let server_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| EvidentialError::Crypto(format!("invalid server cert PEM: {e}")))?;
    if server_certs.is_empty() {
        return Err(EvidentialError::Crypto(
            "server cert PEM contains no certificates".to_string(),
        ));
    }

    let mut key_cursor = Cursor::new(&mtls.server_key_pem);
    let server_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| EvidentialError::Crypto(format!("invalid server key PEM: {e}")))?
        .ok_or_else(|| {
            EvidentialError::Crypto("server key PEM contains no private key".to_string())
        })?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .map_err(|e| EvidentialError::Crypto(format!("client verifier error: {e}")))?;

    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EvidentialError::Crypto(format!("TLS protocol error: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| EvidentialError::Crypto(format!("server TLS cert error: {e}")))?;
    let server_cfg = Arc::new(server_cfg);

    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| EvidentialError::Io(format!("bind {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| EvidentialError::Io(e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| EvidentialError::Io(e.to_string()))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let allowed_ids: Vec<String> = mtls
        .allowed_client_spiffe_ids
        .into_iter()
        .map(|id| id.as_str().to_string())
        .collect();
    let io_timeout = mtls.io_timeout;

    std::thread::Builder::new()
        .name("arkhe-tee-evidential-service".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let req_start = std::time::Instant::now();
                        metrics::counter!(
                            "arkhe_evidence_tcp_connections_total",
                            "service" => "arkhe-evidence-service",
                            "outcome" => "accepted"
                        )
                        .increment(1);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(io_timeout));
                        let _ = stream.set_write_timeout(Some(io_timeout));
                        let Ok(mut conn) = ServerConnection::new(Arc::clone(&server_cfg)) else {
                            metrics::counter!(
                                "arkhe_evidence_tls_handshake_errors_total",
                                "service" => "arkhe-evidence-service"
                            )
                            .increment(1);
                            continue;
                        };
                        let mut handshake_ok = true;
                        while conn.is_handshaking() {
                            if conn.complete_io(&mut stream).is_err() {
                                handshake_ok = false;
                                break;
                            }
                        }
                        if !handshake_ok {
                            metrics::counter!(
                                "arkhe_evidence_tls_handshake_errors_total",
                                "service" => "arkhe-evidence-service"
                            )
                            .increment(1);
                            continue;
                        }
                        let peer_authorized = conn
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|leaf| {
                                let ids = extract_spiffe_ids_from_cert_der(leaf.as_ref());
                                ids.iter().any(|id| allowed_ids.iter().any(|a| a == id))
                            })
                            .unwrap_or(false);
                        if !peer_authorized {
                            metrics::counter!(
                                "arkhe_evidence_tcp_connections_total",
                                "service" => "arkhe-evidence-service",
                                "outcome" => "unauthorized"
                            )
                            .increment(1);
                            continue;
                        }
                        metrics::counter!(
                            "arkhe_evidence_tcp_connections_total",
                            "service" => "arkhe-evidence-service",
                            "outcome" => "authorized"
                        )
                        .increment(1);
                        let mut tls_stream = StreamOwned::new(conn, stream);
                        let mut line = String::new();
                        {
                            let mut reader = BufReader::new(&mut tls_stream);
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                continue;
                            }
                        }
                        let (method_label, resp) =
                            match serde_json::from_str::<RpcRequest>(line.trim()) {
                                Ok(req) => (rpc_method_label(&req), service.handle_request(req)),
                                Err(e) => {
                                    ("invalid", RpcResponse::Err(format!("invalid request: {e}")))
                                }
                            };
                        let status_label = match &resp {
                            RpcResponse::Err(_) => "error",
                            _ => "ok",
                        };
                        metrics::histogram!(
                            "arkhe_evidence_request_duration_seconds",
                            "service" => "arkhe-evidence-service",
                            "method" => method_label,
                            "status" => status_label
                        )
                        .record(req_start.elapsed().as_secs_f64());
                        if let Ok(mut out) = serde_json::to_string(&resp) {
                            out.push('\n');
                            let _ = tls_stream.write_all(out.as_bytes());
                            let _ = tls_stream.flush();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| EvidentialError::Io(format!("spawn service thread: {e}")))?;

    Ok(MtlsServerHandle {
        local_addr,
        metrics_handle: Some(metrics_handle),
        stop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enclave::SealedEnclaveSigner;
    use crate::witness::{InMemoryWitness, WitnessQuorumAnchor};
    use arkhe_evidence_client::{PinnedEnclaveTrust, SpiffeIdentity, TeePlatform};
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use std::io::Read;
    use tempfile::tempdir;

    #[test]
    fn loopback_metrics_listener_reports_tcp_connections_and_tls_errors() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("evidence.wal");
        let root_sk = Ed25519SigningKey::from_bytes(&[7u8; 32]);
        let measurement = "aa".repeat(32);
        let signer = Arc::new(
            SealedEnclaveSigner::provision(
                TeePlatform::AwsNitroEnclave,
                measurement.clone(),
                &root_sk,
            )
            .unwrap(),
        );
        let witness = Arc::new(InMemoryWitness::new("w1", [1u8; 32]));
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::AwsNitroEnclave,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses: vec![],
            witness_quorum_threshold: 1,
        };
        let quorum = Arc::new(WitnessQuorumAnchor::new(vec![witness], 1, trust).unwrap());
        let svc = Arc::new(TeeEvidentialService::open(wal_path, signer, quorum).unwrap());

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.key_pair.serialize_pem().into_bytes();

        let mtls = MtlsServerConfig {
            server_cert_pem: cert_pem.clone(),
            server_key_pem: key_pem,
            client_ca_bundle_pem: cert_pem,
            allowed_client_spiffe_ids: vec![
                SpiffeIdentity::parse("spiffe://arkhe.local/client").unwrap()
            ],
            io_timeout: Duration::from_millis(200),
        };

        let handle =
            spawn_mtls_service_with_metrics(svc, "127.0.0.1:0", "127.0.0.1:0", mtls).unwrap();

        // Trigger a TCP connection + TLS handshake error with non-TLS bytes.
        let mut bad_client = TcpStream::connect(handle.local_addr()).unwrap();
        let _ = bad_client.write_all(b"NOT_TLS_HANDSHAKE\r\n");
        let _ = bad_client.shutdown(std::net::Shutdown::Write);
        std::thread::sleep(Duration::from_millis(50));

        // Record a sample RPC latency observation to verify histogram bucket emission.
        metrics::histogram!(
            "arkhe_evidence_request_duration_seconds",
            "service" => "arkhe-evidence-service",
            "method" => "len",
            "status" => "ok"
        )
        .record(0.012);

        let metrics_addr = handle.metrics_addr().expect("metrics listener addr");
        let mut metrics_stream = TcpStream::connect(metrics_addr).unwrap();
        metrics_stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        metrics_stream.read_to_string(&mut body).unwrap();

        assert!(body.starts_with("HTTP/1.1 200 OK"));
        assert!(body.contains("arkhe_evidence_tcp_connections_total"));
        assert!(body.contains("arkhe_evidence_tls_handshake_errors_total"));
        assert!(body.contains("arkhe_evidence_request_duration_seconds_bucket"));
        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
    }

    struct CountingWitness {
        inner: InMemoryWitness,
        cosign_calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingWitness {
        fn new(id: &str, seed: [u8; 32]) -> Self {
            Self {
                inner: InMemoryWitness::new(id, seed),
                cosign_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.cosign_calls.load(Ordering::SeqCst)
        }
    }

    impl crate::witness::RemoteWitness for CountingWitness {
        fn witness_id(&self) -> &str {
            self.inner.witness_id()
        }

        fn public_key_hex(&self) -> String {
            self.inner.public_key_hex()
        }

        fn cosign(
            &self,
            checkpoint: &SignedCheckpoint,
            trust: &PinnedEnclaveTrust,
        ) -> Result<arkhe_evidence_client::WitnessCosignature, EvidentialError> {
            self.cosign_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.cosign(checkpoint, trust)
        }
    }

    fn build_test_quorum_service(
        wal_path: &Path,
        quorum_threshold: usize,
    ) -> (
        TeeEvidentialService,
        Arc<SealedEnclaveSigner>,
        Arc<WitnessQuorumAnchor>,
        Vec<Arc<InMemoryWitness>>,
        PinnedEnclaveTrust,
    ) {
        let root_sk = Ed25519SigningKey::from_bytes(&[9u8; 32]);
        let measurement = "bb".repeat(32);
        let signer = Arc::new(
            SealedEnclaveSigner::provision(
                TeePlatform::AwsNitroEnclave,
                measurement.clone(),
                &root_sk,
            )
            .unwrap(),
        );
        let w1 = Arc::new(InMemoryWitness::new("w1", [11u8; 32]));
        let w2 = Arc::new(InMemoryWitness::new("w2", [12u8; 32]));
        let w3 = Arc::new(InMemoryWitness::new("w3", [13u8; 32]));
        let trusted_witnesses = vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ];
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::AwsNitroEnclave,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses,
            witness_quorum_threshold: quorum_threshold,
        };
        let witnesses: Vec<Arc<dyn crate::witness::RemoteWitness>> =
            vec![w1.clone(), w2.clone(), w3.clone()];
        let quorum =
            Arc::new(WitnessQuorumAnchor::new(witnesses, quorum_threshold, trust.clone()).unwrap());
        let svc = TeeEvidentialService::open(wal_path, signer.clone(), quorum.clone()).unwrap();
        (svc, signer, quorum, vec![w1, w2, w3], trust)
    }

    #[test]
    fn wal_write_failure_leaves_witness_quorum_state_untouched() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("evidence.wal");

        let root_sk = Ed25519SigningKey::from_bytes(&[17u8; 32]);
        let measurement = "cc".repeat(32);
        let signer = Arc::new(
            SealedEnclaveSigner::provision(
                TeePlatform::AwsNitroEnclave,
                measurement.clone(),
                &root_sk,
            )
            .unwrap(),
        );
        let w1 = Arc::new(CountingWitness::new("w1", [21u8; 32]));
        let w2 = Arc::new(CountingWitness::new("w2", [22u8; 32]));
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::AwsNitroEnclave,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses: vec![w1.inner.trusted_descriptor(), w2.inner.trusted_descriptor()],
            witness_quorum_threshold: 2,
        };
        let quorum = Arc::new(
            WitnessQuorumAnchor::new(vec![w1.clone(), w2.clone()], 2, trust.clone()).unwrap(),
        );
        let svc = TeeEvidentialService::open(&wal_path, signer, quorum.clone()).unwrap();

        // First append succeeds normally.
        let r0 = svc.handle_request(RpcRequest::Append {
            payload: b"record-0".to_vec(),
        });
        assert!(matches!(r0, RpcResponse::Receipt(_)));
        assert_eq!(w1.calls(), 1);
        assert_eq!(w2.calls(), 1);
        assert_eq!(quorum.latest_checkpoint().unwrap().tree_size, 1);
        let wal_len_after_r0 = std::fs::metadata(&wal_path).unwrap().len();

        // Inject WAL write failure: witness quorum MUST NOT be invoked or mutated.
        svc.inject_next_wal_write_failure();
        let failed = svc.handle_request(RpcRequest::Append {
            payload: b"record-fail".to_vec(),
        });
        match failed {
            RpcResponse::Err(msg) => assert!(msg.contains("wal write failed"), "msg={msg}"),
            other => panic!("expected WAL write error, got {other:?}"),
        }
        assert_eq!(w1.calls(), 1, "witness 1 must not be called on WAL failure");
        assert_eq!(w2.calls(), 1, "witness 2 must not be called on WAL failure");
        assert_eq!(quorum.latest_checkpoint().unwrap().tree_size, 1);
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            wal_len_after_r0
        );
        assert!(matches!(
            svc.handle_request(RpcRequest::Len),
            RpcResponse::Len(1)
        ));

        // Subsequent append succeeds cleanly with index 1 and tree_size 2.
        let r1 = svc.handle_request(RpcRequest::Append {
            payload: b"record-1".to_vec(),
        });
        match r1 {
            RpcResponse::Receipt(receipt) => {
                assert_eq!(receipt.record.index, 1);
                assert_eq!(receipt.tree_size, 2);
                receipt.checkpoint.verify_pinned(&trust).unwrap();
            }
            other => panic!("expected Receipt after recovery, got {other:?}"),
        }
        assert_eq!(w1.calls(), 2);
        assert_eq!(w2.calls(), 2);
        assert_eq!(quorum.latest_checkpoint().unwrap().tree_size, 2);
    }

    #[test]
    fn quorum_failure_rolls_back_wal_via_truncation() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("evidence.wal");
        let (svc, signer, quorum, witnesses, _trust) = build_test_quorum_service(&wal_path, 2);

        let r0 = svc.handle_request(RpcRequest::Append {
            payload: b"committed-0".to_vec(),
        });
        assert!(matches!(r0, RpcResponse::Receipt(_)));
        let wal_len_before = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len_before > 0);

        // Take 2 of 3 witnesses offline so quorum (2) cannot be reached.
        witnesses[0].set_online(false);
        witnesses[1].set_online(false);

        let resp = svc.handle_request(RpcRequest::Append {
            payload: b"uncommitted-1".to_vec(),
        });
        match resp {
            RpcResponse::Err(msg) => assert!(msg.contains("witness quorum failed"), "msg={msg}"),
            other => panic!("expected quorum failure, got {other:?}"),
        }

        // WAL must be truncated back to its exact pre-append length and memory untouched.
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            wal_len_before,
            "WAL must be rolled back on quorum failure"
        );
        assert!(matches!(
            svc.handle_request(RpcRequest::Len),
            RpcResponse::Len(1)
        ));
        assert_eq!(quorum.latest_checkpoint().unwrap().tree_size, 1);

        // Reopening from WAL recovers only the single committed record.
        let reopened = TeeEvidentialService::open(&wal_path, signer, quorum).unwrap();
        assert!(matches!(
            reopened.handle_request(RpcRequest::Len),
            RpcResponse::Len(1)
        ));
    }

    #[test]
    fn witness_detects_equivocation_and_tree_size_regression() {
        use crate::witness::RemoteWitness;

        let root_sk = Ed25519SigningKey::from_bytes(&[31u8; 32]);
        let measurement = "dd".repeat(32);
        let signer = SealedEnclaveSigner::provision(
            TeePlatform::AwsNitroEnclave,
            measurement.clone(),
            &root_sk,
        )
        .unwrap();
        let witness = InMemoryWitness::new("w-eq", [32u8; 32]);
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::AwsNitroEnclave,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses: vec![witness.trusted_descriptor()],
            witness_quorum_threshold: 1,
        };

        let make_cp = |tree_size: u64, root: [u8; 32], record_hash: [u8; 32], ts: u64| {
            let msg = SignedCheckpoint::signing_bytes(tree_size, &root, &record_hash, ts);
            let sig = signer.sign_checkpoint(&msg).unwrap();
            SignedCheckpoint {
                tree_size,
                mmr_root_hex: hex::encode(root),
                latest_record_hash_hex: hex::encode(record_hash),
                timestamp: ts,
                public_key_hex: signer.public_key_hex(),
                signature_hex: hex::encode(sig),
                attestation: signer.attestation(),
                witness_cosignatures: Vec::new(),
            }
        };

        // Valid checkpoint at tree_size = 2.
        let cp_valid = make_cp(2, [0xaa; 32], [0x10; 32], 100);
        assert!(witness.cosign(&cp_valid, &trust).is_ok());

        // Equivocation: same tree_size = 2 with a different MMR root must be rejected.
        let cp_equivocation = make_cp(2, [0xbb; 32], [0x11; 32], 101);
        let eq_err = witness
            .cosign(&cp_equivocation, &trust)
            .expect_err("equivocation must be rejected");
        assert!(matches!(eq_err, EvidentialError::AnchorMismatch(_)));

        // Regression: smaller tree_size = 1 must be rejected.
        let cp_regression = make_cp(1, [0xcc; 32], [0x12; 32], 102);
        let reg_err = witness
            .cosign(&cp_regression, &trust)
            .expect_err("tree_size regression must be rejected");
        assert!(matches!(reg_err, EvidentialError::AnchorMismatch(_)));
    }
}
