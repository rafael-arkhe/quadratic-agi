//! Remote TEE/HSM Evidential Transparency Log Service (`arkhe-evidence-service`).
//!
//! Strictly separated from operational client crates (`arkhe-evidence-client`):
//! operational runtimes MUST NOT depend on this crate.

#![deny(unsafe_code)]

pub mod enclave;
pub mod service;
pub mod telemetry;
pub mod witness;

pub use enclave::{EnclaveSigner, MonotonicEnclaveClock, SealedEnclaveSigner};
pub use service::{
    spawn_mtls_service, spawn_mtls_service_with_metrics, MtlsServerConfig, MtlsServerHandle,
    TeeEvidentialService,
};
pub use witness::{InMemoryWitness, RemoteWitness, WitnessQuorumAnchor};
