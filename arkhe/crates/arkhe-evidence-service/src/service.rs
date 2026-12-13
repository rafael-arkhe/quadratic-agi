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
        })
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

                // Obtain remote witness quorum co-signatures BEFORE committing WAL or issuing receipt.
                let cosigned_checkpoint = match self.quorum.anchor_and_cosign(unsigned_witness_cp) {
                    Ok(cp) => cp,
                    Err(e) => return RpcResponse::Err(format!("witness quorum failed: {e}")),
                };

                let line = match serde_json::to_string(&record) {
                    Ok(l) => l,
                    Err(e) => return RpcResponse::Err(format!("serialize error: {e}")),
                };
                if let Err(e) = append_wal_line(&state.wal_path, &line) {
                    return RpcResponse::Err(format!("wal write failed: {e}"));
                }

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

fn append_wal_line(path: &Path, line: &str) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

/// Handle to a running mTLS [`TeeEvidentialService`] listener.
pub struct MtlsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl MtlsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint(&self) -> String {
        self.local_addr.to_string()
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
    }
}

impl Drop for MtlsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a mutual-TLS + SPIFFE-authenticated listener for [`TeeEvidentialService`].
pub fn spawn_mtls_service(
    service: Arc<TeeEvidentialService>,
    bind_addr: &str,
    mtls: MtlsServerConfig,
) -> Result<MtlsServerHandle, EvidentialError> {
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
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(io_timeout));
                        let _ = stream.set_write_timeout(Some(io_timeout));
                        let Ok(mut conn) = ServerConnection::new(Arc::clone(&server_cfg)) else {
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
                            continue;
                        }
                        let mut tls_stream = StreamOwned::new(conn, stream);
                        let mut line = String::new();
                        {
                            let mut reader = BufReader::new(&mut tls_stream);
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                continue;
                            }
                        }
                        let start = std::time::Instant::now();
                        let (method, resp) = match serde_json::from_str::<RpcRequest>(line.trim()) {
                            Ok(req) => {
                                let method: &'static str = match &req {
                                    RpcRequest::Append { .. } => "append",
                                    RpcRequest::Len => "len",
                                    RpcRequest::AllRecords => "all_records",
                                    RpcRequest::LatestCheckpoint => "latest_checkpoint",
                                    RpcRequest::ConsistencyProof { .. } => "consistency_proof",
                                    RpcRequest::PublicKeyHex => "public_key_hex",
                                };
                                let span = tracing::info_span!(
                                    "rpc.server",
                                    otel.kind = "server",
                                    rpc.system = "mtls-json-rpc",
                                    rpc.method = method,
                                );
                                let _entered = span.enter();
                                (method, service.handle_request(req))
                            }
                            Err(e) => {
                                ("invalid", RpcResponse::Err(format!("invalid request: {e}")))
                            }
                        };
                        let ok = !matches!(resp, RpcResponse::Err(_));
                        crate::telemetry::record_rpc(method, ok, start.elapsed().as_secs_f64());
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

    Ok(MtlsServerHandle { local_addr, stop })
}
