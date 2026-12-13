//! Operational client crate for the remote TEE evidential transparency log.
//!
//! By design this crate exposes ONLY the append-only client trait, mTLS +
//! SPIFFE/SPIRE transport, pinned hardware attestation verification, and
//! witness quorum validation. It contains NO WAL writer, NO daemon server,
//! NO `EvidenceChain`, and NO `ML-DSA-65` signing key custody.

#![deny(unsafe_code)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("`local-dev-simulator` feature must never be enabled in release/production builds");

pub mod client;
pub mod mmr;
pub mod spiffe;
pub mod types;

#[cfg(any(test, feature = "local-dev-simulator"))]
pub mod simulator;

pub use client::{
    EvidentialLogClient, FailClosedErrorClient, MtlsClientConfig, MtlsEvidentialLogClient,
};
pub use mmr::{
    verify_mmr_consistency, verify_mmr_inclusion, Blake3Mmr, MmrConsistencyProof,
    MmrInclusionProof, BLAKE3_LEN,
};
pub use spiffe::{
    extract_spiffe_id_from_cert_der, extract_spiffe_ids_from_cert_der, SpiffeIdentity,
};
pub use types::{
    decode_32, derive_enclave_report_data, verify_records_against_anchor, EvidentialError,
    EvidentialReceipt, EvidentialRecord, PinnedEnclaveTrust, RpcRequest, RpcResponse,
    SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness, WitnessCosignature,
    ATTESTATION_CHAIN_DOMAIN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX, RECORD_HASH_DOMAIN,
    REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};

#[cfg(any(test, feature = "local-dev-simulator"))]
pub use simulator::LocalDevSimulatorClient;
