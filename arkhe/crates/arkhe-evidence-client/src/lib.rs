//! Cliente operacional para o log de transparência evidencial remoto em TEE.
//!
//! Por construção, esta crate expõe exclusivamente a trait de cliente append-only,
//! transporte mTLS + SPIFFE/SPIRE validado no handshake TLS, ancoragem monotônica
//! em memória e delegação integral da verificação criptográfica para a crate
//! compartilhada [`arkhe_evidence_verify`]. Não contém escritor de WAL, daemon,
//! `EvidenceChain` nem custódia de chaves privadas `ML-DSA-65`.

#![deny(unsafe_code)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("`local-dev-simulator` feature must never be enabled in release/production builds");

pub mod client;
pub mod types;

pub use arkhe_evidence_verify::anchor;
pub use arkhe_evidence_verify::mmr;
pub use arkhe_evidence_verify::receipt;
pub use arkhe_evidence_verify::spiffe;

#[cfg(any(test, feature = "local-dev-simulator"))]
pub mod simulator;

pub use anchor::{AnchorSnapshot, MonotonicAnchorState};
pub use client::{
    EvidentialLogClient, FailClosedErrorClient, MtlsClientConfig, MtlsEvidentialLogClient,
};
pub use mmr::{
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_mmr_consistency, verify_mmr_inclusion, Blake3Mmr, ConsistencyProof, InclusionProof,
    MmrConsistencyProof, MmrInclusionProof, BLAKE3_LEN, PROFILE_ID,
};
pub use receipt::VerifiedReceipt;
pub use spiffe::{
    extract_spiffe_id_from_cert_der, SpiffeClientCertVerifier, SpiffeIdentity,
    SpiffeServerCertVerifier,
};
pub use types::{
    decode_32, derive_enclave_report_data, verify_records_against_anchor, EvidenceRecord,
    EvidenceVerifyError, EvidentialError, EvidentialReceipt, EvidentialRecord, PinnedEnclaveTrust,
    RpcRequest, RpcResponse, SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness,
    WitnessCosignature, ATTESTATION_CHAIN_DOMAIN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX,
    RECORD_HASH_DOMAIN, REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};

#[cfg(any(test, feature = "local-dev-simulator"))]
pub use simulator::LocalDevSimulatorClient;
