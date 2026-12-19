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
    extract_spiffe_id_from_cert_der, record_leaf_digest, Blake3Mmr, DaemonRequest, DaemonResponse,
    EvidenceClientError, EvidenceRecord, EvidentialReceipt, SignedCheckpoint,
    SpiffeClientCertVerifier, SpiffeIdentity, GENESIS_HASH, PROFILE_ID,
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
    records: Vec<EvidenceRecord>,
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
    fail_next_wal_write: Arc<AtomicBool>,
}

impl TeeEvidentialService {
    pub fn open(
        wal_path: impl Into<PathBuf>,
        signer: Arc<dyn EnclaveSigner>,
        quorum: Arc<WitnessQuorumAnchor>,
    ) -> Result<Self, EvidenceClientError> {
        let wal_path = wal_path.into();
        let mut records = Vec::new();
        let mut mmr = Blake3Mmr::new();

        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| EvidenceClientError::Io(e.to_string()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: EvidenceRecord = serde_json::from_str(&line)
                    .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
                mmr.push(&rec.mmr_leaf_bytes());
                records.push(rec);
            }
            EvidenceRecord::verify_slice(&records)?;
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
            fail_next_wal_write: Arc::new(AtomicBool::new(false)),
        })
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn inject_next_wal_write_failure(&self) {
        self.fail_next_wal_write.store(true, Ordering::SeqCst);
    }

    pub fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Append { payload } => {
                let mut state = self.state.lock().unwrap();
                let index = state.records.len() as u64;
                let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                let timestamp = self.clock.next_timestamp();
                let record = EvidenceRecord::build(index, payload, timestamp, prev_hash);

                // Compute speculative next MMR root & inclusion proof without committing yet.
                let mut next_mmr = state.mmr.clone();
                next_mmr.push(&record.mmr_leaf_bytes());
                let tree_size = next_mmr.len();
                let mmr_root = next_mmr.root();
                let inclusion_proof = match next_mmr.inclusion_proof(index) {
                    Ok(p) => p,
                    Err(e) => return DaemonResponse::Err(format!("inclusion proof error: {e}")),
                };

                let msg =
                    SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, timestamp);
                let sig = match self.signer.sign_checkpoint(&msg) {
                    Ok(s) => s,
                    Err(e) => {
                        return DaemonResponse::Err(format!("ML-DSA-65 enclave sign failed: {e}"))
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
                    Err(e) => return DaemonResponse::Err(format!("serialize error: {e}")),
                };

                #[cfg(test)]
                if self.fail_next_wal_write.swap(false, Ordering::SeqCst) {
                    return DaemonResponse::Err("wal write failed: injected fault".to_string());
                }
                let pre_wal_len = match append_wal_line(&state.wal_path, &line) {
                    Ok(prev_len) => prev_len,
                    Err(e) => return DaemonResponse::Err(format!("wal write failed: {e}")),
                };

                // Obtain remote witness quorum co-signatures; on quorum failure, roll back
                // the WAL via truncation so disk and in-memory state stay fail-closed.
                let cosigned_checkpoint = match self.quorum.anchor_and_cosign(unsigned_witness_cp) {
                    Ok(cp) => cp,
                    Err(e) => {
                        let _ = rollback_wal(&state.wal_path, pre_wal_len);
                        return DaemonResponse::Err(format!("witness quorum failed: {e}"));
                    }
                };

                state.mmr = next_mmr;
                state.records.push(record.clone());
                state.latest_checkpoint = Some(cosigned_checkpoint.clone());

                let leaf_digest_hex = hex::encode(record_leaf_digest(&record.mmr_leaf_bytes()));
                DaemonResponse::Receipt(Box::new(EvidentialReceipt {
                    mmr_profile: PROFILE_ID.to_string(),
                    leaf_digest_hex,
                    record,
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    inclusion_proof,
                    checkpoint: cosigned_checkpoint,
                }))
            }
            DaemonRequest::Len => DaemonResponse::Len(self.state.lock().unwrap().records.len()),
            DaemonRequest::RecordAt { index } => DaemonResponse::Record(
                self.state
                    .lock()
                    .unwrap()
                    .records
                    .get(index as usize)
                    .cloned(),
            ),
            DaemonRequest::AllRecords => {
                DaemonResponse::Records(self.state.lock().unwrap().records.clone())
            }
            DaemonRequest::LatestHash => {
                let hash = self
                    .state
                    .lock()
                    .unwrap()
                    .records
                    .last()
                    .map(|r| r.hash)
                    .unwrap_or(GENESIS_HASH);
                DaemonResponse::Hash(hex::encode(hash))
            }
            DaemonRequest::LatestCheckpoint => {
                DaemonResponse::Checkpoint(self.state.lock().unwrap().latest_checkpoint.clone())
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let state = self.state.lock().unwrap();
                match state.mmr.consistency_proof(first_size, second_size) {
                    Ok(p) => DaemonResponse::ConsistencyProof(p),
                    Err(e) => DaemonResponse::Err(format!(
                        "cannot prove consistency {first_size} -> {second_size}: {e}"
                    )),
                }
            }
            DaemonRequest::PublicKeyHex => {
                DaemonResponse::PublicKeyHex(self.signer.public_key_hex())
            }
        }
    }
}

fn open_wal_append_file(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn append_wal_line(path: &Path, line: &str) -> Result<u64, std::io::Error> {
    let mut file = open_wal_append_file(path)?;
    let pre_len = file.metadata()?.len();
    let write_res = writeln!(file, "{line}")
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    if let Err(e) = write_res {
        let _ = file.set_len(pre_len);
        let _ = file.sync_all();
        return Err(e);
    }
    Ok(pre_len)
}

fn rollback_wal(path: &Path, pre_len: u64) -> Result<(), std::io::Error> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(pre_len)?;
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

fn rpc_method_label(req: &DaemonRequest) -> &'static str {
    match req {
        DaemonRequest::Append { .. } => "append",
        DaemonRequest::Len => "len",
        DaemonRequest::RecordAt { .. } => "record_at",
        DaemonRequest::AllRecords => "all_records",
        DaemonRequest::LatestHash => "latest_hash",
        DaemonRequest::LatestCheckpoint => "latest_checkpoint",
        DaemonRequest::ConsistencyProof { .. } => "consistency_proof",
        DaemonRequest::PublicKeyHex => "public_key_hex",
    }
}

/// Starts a mutual-TLS + SPIFFE-authenticated listener for [`TeeEvidentialService`]
/// along with a dedicated loopback Prometheus HTTP `/metrics` listener.
pub fn spawn_mtls_service(
    service: Arc<TeeEvidentialService>,
    bind_addr: &str,
    mtls: MtlsServerConfig,
) -> Result<MtlsServerHandle, EvidenceClientError> {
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
) -> Result<MtlsServerHandle, EvidenceClientError> {
    let _ = arkhe_observability::prometheus_handle();
    let metrics_handle =
        arkhe_observability::spawn_sync_metrics_server(metrics_bind_addr, "arkhe-evidence-service")
            .map_err(|e| {
                EvidenceClientError::Io(format!("bind metrics {metrics_bind_addr}: {e}"))
            })?;

    let mut client_roots = RootCertStore::empty();
    let mut ca_cursor = Cursor::new(&mtls.client_ca_bundle_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid client CA bundle: {e}")))?;
    if ca_certs.is_empty() {
        return Err(EvidenceClientError::Crypto(
            "client CA bundle contains no certificates".to_string(),
        ));
    }
    for cert in ca_certs {
        client_roots.add(cert).map_err(|e| {
            EvidenceClientError::Crypto(format!("failed to add client CA cert: {e}"))
        })?;
    }

    let mut cert_cursor = Cursor::new(&mtls.server_cert_pem);
    let server_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid server cert PEM: {e}")))?;
    if server_certs.is_empty() {
        return Err(EvidenceClientError::Crypto(
            "server cert PEM contains no certificates".to_string(),
        ));
    }

    let mut key_cursor = Cursor::new(&mtls.server_key_pem);
    let server_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid server key PEM: {e}")))?
        .ok_or_else(|| {
            EvidenceClientError::Crypto("server key PEM contains no private key".to_string())
        })?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base_client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .map_err(|e| EvidenceClientError::Crypto(format!("client verifier error: {e}")))?;
    let client_verifier = Arc::new(SpiffeClientCertVerifier::new(
        base_client_verifier,
        mtls.allowed_client_spiffe_ids.clone(),
    ));

    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EvidenceClientError::Crypto(format!("TLS protocol error: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| EvidenceClientError::Crypto(format!("server TLS cert error: {e}")))?;
    let server_cfg = Arc::new(server_cfg);

    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| EvidenceClientError::Io(format!("bind {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;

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
                            .and_then(|leaf| extract_spiffe_id_from_cert_der(leaf.as_ref()).ok())
                            .map(|id| allowed_ids.iter().any(|a| a == id.as_str()))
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
                            match serde_json::from_str::<DaemonRequest>(line.trim()) {
                                Ok(req) => (rpc_method_label(&req), service.handle_request(req)),
                                Err(e) => (
                                    "invalid",
                                    DaemonResponse::Err(format!("invalid request: {e}")),
                                ),
                            };
                        let status_label = match &resp {
                            DaemonResponse::Err(_) => "error",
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
        .map_err(|e| EvidenceClientError::Io(format!("spawn service thread: {e}")))?;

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
    use crate::witness::{InMemoryWitness, RemoteWitness, WitnessQuorumAnchor};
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

    fn issue_spiffe_cert(
        ca_cert: &rcgen::Certificate,
        ca_key: &rcgen::KeyPair,
        dns: &str,
        spiffe_uri: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![dns.to_string()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::URI(spiffe_uri.try_into().unwrap()));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, ca_cert, ca_key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    #[tokio::test]
    async fn mtls_spiffe_verified_receipt_concurrency_and_rogue_rejection() {
        use arkhe_evidence_client::{
            EvidentialClient, MtlsClientConfig, MtlsEvidentialClient, TrustedWitness,
        };

        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();

        let server_id = "spiffe://arkhe.test/ns/tee/sa/evidence";
        let client_id = "spiffe://arkhe.test/ns/runtime/sa/client";
        let rogue_id = "spiffe://arkhe.test/ns/untrusted/sa/rogue";

        let (server_cert_pem, server_key_pem) =
            issue_spiffe_cert(&ca_cert, &ca_key, "localhost", server_id);
        let (client_cert_pem, client_key_pem) =
            issue_spiffe_cert(&ca_cert, &ca_key, "localhost", client_id);
        let (rogue_cert_pem, rogue_key_pem) =
            issue_spiffe_cert(&ca_cert, &ca_key, "localhost", rogue_id);

        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("evidence_e2e.wal");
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
        let w1 = Arc::new(InMemoryWitness::new("w1", [0x11u8; 32]));
        let w2 = Arc::new(InMemoryWitness::new("w2", [0x22u8; 32]));
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::AwsNitroEnclave,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses: vec![
                TrustedWitness {
                    witness_id: "w1".to_string(),
                    public_key_hex: w1.public_key_hex(),
                },
                TrustedWitness {
                    witness_id: "w2".to_string(),
                    public_key_hex: w2.public_key_hex(),
                },
            ],
            witness_quorum_threshold: 2,
        };
        let quorum = Arc::new(WitnessQuorumAnchor::new(vec![w1, w2], 2, trust.clone()).unwrap());
        let svc = Arc::new(TeeEvidentialService::open(wal_path, signer, quorum).unwrap());

        let mtls = MtlsServerConfig {
            server_cert_pem,
            server_key_pem,
            client_ca_bundle_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).unwrap()],
            io_timeout: Duration::from_secs(5),
        };
        let handle =
            spawn_mtls_service_with_metrics(svc, "127.0.0.1:0", "127.0.0.1:0", mtls).unwrap();

        let client = Arc::new(
            MtlsEvidentialClient::new(MtlsClientConfig {
                endpoint: handle.endpoint(),
                server_name: "localhost".to_string(),
                workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
                expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
                client_cert_pem,
                client_key_pem,
                ca_bundle_pem: ca_pem.clone(),
                pinned_trust: trust.clone(),
                connect_timeout: Duration::from_secs(5),
                rpc_timeout: Duration::from_secs(5),
            })
            .unwrap()
            .with_consistency_verification(true),
        );

        let r1 = client.append(b"payload-1".to_vec()).await.unwrap();
        assert_eq!(r1.mmr_profile, PROFILE_ID);
        assert_eq!(r1.leaf_digest_hex.len(), 64);
        assert_eq!(r1.tree_size, 1);

        let r2 = client.append(b"payload-2".to_vec()).await.unwrap();
        assert_eq!(r2.tree_size, 2);
        assert_eq!(client.anchor_state().snapshot().tree_size, 2);

        // Anexações concorrentes devem suceder sem falsos rollbacks.
        let mut tasks = Vec::new();
        for i in 0..8usize {
            let c = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                c.append(format!("concurrent-{i}").into_bytes())
                    .await
                    .unwrap()
            }));
        }
        for t in tasks {
            let rec = t.await.unwrap();
            assert_eq!(rec.mmr_profile, PROFILE_ID);
        }
        assert_eq!(client.anchor_state().snapshot().tree_size, 10);

        // Cliente com SPIFFE ID não autorizado deve falhar no handshake TLS antes de RPC.
        let rogue_client = MtlsEvidentialClient::new(MtlsClientConfig {
            endpoint: handle.endpoint(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(rogue_id).unwrap(),
            expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
            client_cert_pem: rogue_cert_pem,
            client_key_pem: rogue_key_pem,
            ca_bundle_pem: ca_pem,
            pinned_trust: trust,
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .unwrap();
        let err = rogue_client
            .append(b"rogue-write".to_vec())
            .await
            .expect_err("rogue SPIFFE client must be rejected during TLS handshake");
        assert!(
            matches!(
                err,
                EvidenceClientError::Unavailable(_)
                    | EvidenceClientError::SpiffeIdentityMismatch(_)
            ),
            "expected TLS handshake rejection, got: {err:?}"
        );
    }

    fn build_quorum_test_service(
        wal_path: PathBuf,
    ) -> (
        Arc<TeeEvidentialService>,
        Arc<SealedEnclaveSigner>,
        Vec<Arc<InMemoryWitness>>,
        PinnedEnclaveTrust,
    ) {
        let root_sk = Ed25519SigningKey::from_bytes(&[9u8; 32]);
        let measurement = "bb".repeat(32);
        let signer = Arc::new(
            SealedEnclaveSigner::provision(TeePlatform::HsmKms, measurement.clone(), &root_sk)
                .expect("provision signer"),
        );
        let w1 = Arc::new(InMemoryWitness::new("witness-alpha", [11u8; 32]));
        let w2 = Arc::new(InMemoryWitness::new("witness-beta", [12u8; 32]));
        let w3 = Arc::new(InMemoryWitness::new("witness-gamma", [13u8; 32]));
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::HsmKms,
            expected_measurement_hex: measurement,
            attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
            pinned_public_key_hex: signer.public_key_hex(),
            trusted_witnesses: vec![
                w1.trusted_descriptor(),
                w2.trusted_descriptor(),
                w3.trusted_descriptor(),
            ],
            witness_quorum_threshold: 2,
        };
        let witnesses_dyn: Vec<Arc<dyn crate::witness::RemoteWitness>> = vec![
            Arc::clone(&w1) as _,
            Arc::clone(&w2) as _,
            Arc::clone(&w3) as _,
        ];
        let quorum =
            Arc::new(WitnessQuorumAnchor::new(witnesses_dyn, 2, trust.clone()).expect("quorum"));
        let svc = Arc::new(
            TeeEvidentialService::open(wal_path, Arc::clone(&signer) as _, quorum)
                .expect("open service"),
        );
        (svc, signer, vec![w1, w2, w3], trust)
    }

    #[test]
    fn wal_write_failure_does_not_advance_witness_state_and_next_append_succeeds() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("evidence.wal");
        let (svc, _signer, witnesses, trust) = build_quorum_test_service(wal_path.clone());

        // Primeiro append válido para estabelecer estado inicial.
        let first = svc.handle_request(DaemonRequest::Append {
            payload: b"evento-1".to_vec(),
        });
        let first_receipt = match first {
            DaemonResponse::Receipt(r) => r,
            other => panic!("esperado Receipt no primeiro append, obtido {other:?}"),
        };
        assert_eq!(first_receipt.tree_size, 1);
        first_receipt
            .checkpoint
            .verify_pinned(&trust)
            .expect("checkpoint 1 válido");
        for w in &witnesses {
            assert_eq!(
                w.last_seen(),
                Some((1, first_receipt.mmr_root_hex.clone())),
                "testemunha deve registrar tree_size=1"
            );
        }

        // Injeta falha de escrita no WAL no próximo append.
        svc.inject_next_wal_write_failure();
        let failed = svc.handle_request(DaemonRequest::Append {
            payload: b"evento-falha-wal".to_vec(),
        });
        assert!(
            matches!(failed, DaemonResponse::Err(ref msg) if msg.contains("wal write failed")),
            "falha injetada de WAL deve retornar erro: {failed:?}"
        );

        // Nenhuma testemunha pode ter avançado além de tree_size=1.
        for w in &witnesses {
            assert_eq!(
                w.last_seen(),
                Some((1, first_receipt.mmr_root_hex.clone())),
                "estado last_seen da testemunha não pode avançar após falha de WAL"
            );
        }
        assert!(matches!(
            svc.handle_request(DaemonRequest::Len),
            DaemonResponse::Len(1)
        ));

        // O append seguinte deve ter sucesso sem falsos positivos de equivocação.
        let second = svc.handle_request(DaemonRequest::Append {
            payload: b"evento-2-recuperado".to_vec(),
        });
        let second_receipt = match second {
            DaemonResponse::Receipt(r) => r,
            other => panic!("esperado Receipt após recuperação de WAL, obtido {other:?}"),
        };
        assert_eq!(second_receipt.tree_size, 2);
        second_receipt
            .checkpoint
            .verify_pinned(&trust)
            .expect("checkpoint 2 válido");
        for w in &witnesses {
            assert_eq!(
                w.last_seen(),
                Some((2, second_receipt.mmr_root_hex.clone()))
            );
        }
    }

    #[test]
    fn quorum_unavailability_rolls_back_wal_and_fails_closed() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("rollback.wal");
        let (svc, _signer, witnesses, trust) = build_quorum_test_service(wal_path.clone());

        // Primeiro append bem-sucedido.
        let r1 = svc.handle_request(DaemonRequest::Append {
            payload: b"ok-1".to_vec(),
        });
        assert!(matches!(r1, DaemonResponse::Receipt(_)));
        let wal_len_after_first = std::fs::metadata(&wal_path).expect("wal metadata").len();
        assert!(wal_len_after_first > 0);

        // Derruba 2 de 3 testemunhas (quórum 2-de-3 fica indisponível).
        witnesses[0].set_online(false);
        witnesses[1].set_online(false);

        let failed = svc.handle_request(DaemonRequest::Append {
            payload: b"sem-quorum".to_vec(),
        });
        assert!(
            matches!(failed, DaemonResponse::Err(ref msg) if msg.contains("witness quorum failed")),
            "append sem quórum deve falhar fechado: {failed:?}"
        );

        // WAL deve ter sido truncado de volta ao tamanho exato após o primeiro registro.
        let wal_len_after_rollback = std::fs::metadata(&wal_path).expect("wal metadata").len();
        assert_eq!(
            wal_len_after_rollback, wal_len_after_first,
            "WAL deve sofrer rollback exato quando o quórum falha"
        );
        assert!(matches!(
            svc.handle_request(DaemonRequest::Len),
            DaemonResponse::Len(1)
        ));

        // Restaura testemunhas e confirma que o próximo append funciona normalmente.
        witnesses[0].set_online(true);
        witnesses[1].set_online(true);
        let r2 = svc.handle_request(DaemonRequest::Append {
            payload: b"ok-2".to_vec(),
        });
        let receipt2 = match r2 {
            DaemonResponse::Receipt(r) => r,
            other => panic!("esperado Receipt após restauração do quórum, obtido {other:?}"),
        };
        assert_eq!(receipt2.tree_size, 2);
        receipt2
            .checkpoint
            .verify_pinned(&trust)
            .expect("checkpoint 2 válido");
    }

    #[test]
    fn witness_rejects_equivocation_and_tree_size_regression() {
        use crate::witness::RemoteWitness;

        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("equivocation.wal");
        let (_svc, signer, witnesses, trust) = build_quorum_test_service(wal_path);

        let root_a = [0x11u8; 32];
        let root_b = [0x22u8; 32];
        let rec_hash = [0x33u8; 32];

        let make_cp = |tree_size: u64, root: [u8; 32], ts: u64| -> SignedCheckpoint {
            let msg = SignedCheckpoint::signing_bytes(tree_size, &root, &rec_hash, ts);
            let sig = signer.sign_checkpoint(&msg).expect("sign cp");
            SignedCheckpoint {
                tree_size,
                mmr_root_hex: hex::encode(root),
                latest_record_hash_hex: hex::encode(rec_hash),
                timestamp: ts,
                public_key_hex: signer.public_key_hex(),
                signature_hex: hex::encode(sig),
                attestation: signer.attestation(),
                witness_cosignatures: Vec::new(),
            }
        };

        // Checkpoint legítimo em tree_size = 2.
        let cp2_a = make_cp(2, root_a, 1_700_000_002);
        witnesses[0]
            .cosign(&cp2_a, &trust)
            .expect("primeira coassinatura em tree_size=2 deve passar");

        // Equivocação: mesmo tree_size = 2 com raiz MMR diferente.
        let cp2_b = make_cp(2, root_b, 1_700_000_003);
        let err_eq = witnesses[0]
            .cosign(&cp2_b, &trust)
            .expect_err("equivocação no mesmo tree_size deve ser rejeitada");
        assert!(
            err_eq.to_string().contains("equivocation"),
            "erro inesperado para equivocação: {err_eq}"
        );

        // Regressão: tree_size = 1 < 2.
        let cp1 = make_cp(1, root_a, 1_700_000_004);
        let err_reg = witnesses[0]
            .cosign(&cp1, &trust)
            .expect_err("regressão de tree_size deve ser rejeitada");
        assert!(
            err_reg.to_string().contains("regression"),
            "erro inesperado para regressão: {err_reg}"
        );
    }
}
