//! Canonical `SafetyEpochLease` v2 verifier and fast-read shared-memory bus for
//! `arkhe-jules-safety-sidecar`.
//!
//! Delegates directly to the shared `arkhe-safety-lease-core` crate
//! (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`), ensuring identical binary signing and
//! verification semantics across Rust and Python runtimes.

pub use arkhe_safety_lease_core::{
    encode_canonical_signing_bytes_v2, LeaseSignature, SafetyEpochLease, SafetyEpochLeaseVerifier,
    SafetyLeaseError, SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_SAFETY_LEASE_BUS_PATH, SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION,
    SAFETY_LEASE_BUS_PATH_ENV,
};
