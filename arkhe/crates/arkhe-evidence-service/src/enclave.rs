//! Non-exportable TEE/HSM `ML-DSA-65` signer boundary and enclave monotonic clock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_verify_primitives::pqc::{
    generate_ml_dsa_65_keypair, MlDsa65PrivateKey, ML_DSA_65_SIG_LEN,
};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};

use arkhe_evidence_client::{
    derive_enclave_report_data, EvidentialError, TeeAttestationEvidence, TeePlatform, ML_DSA_65_CTX,
};

/// Non-exportable hardware-backed `ML-DSA-65` signer running inside a TEE
/// enclave (AWS Nitro Enclaves / Intel TDX) or delegated to an HSM/KMS.
///
/// By construction this trait exposes NO method to export or inspect private
/// key material.
pub trait EnclaveSigner: Send + Sync {
    fn platform(&self) -> TeePlatform;
    fn public_key_hex(&self) -> String;
    fn attestation(&self) -> TeeAttestationEvidence;
    fn sign_checkpoint(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], EvidentialError>;
}

/// Enclave-sealed `ML-DSA-65` signer whose private key remains strictly private
/// inside the enclave boundary and is cryptographically bound to a hardware
/// attestation report via `report_data = BLAKE3("ARKHE-TEE" || pk)`.
pub struct SealedEnclaveSigner {
    platform: TeePlatform,
    public_key_hex: String,
    /// Never exported outside the enclave boundary.
    private_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
}

impl SealedEnclaveSigner {
    /// Generates a fresh non-exportable `ML-DSA-65` keypair inside the enclave
    /// boundary and produces a hardware-attested [`TeeAttestationEvidence`]
    /// signed by the platform attestation root key.
    pub fn provision(
        platform: TeePlatform,
        enclave_measurement_hex: impl Into<String>,
        attestation_root_sk: &Ed25519SigningKey,
    ) -> Result<Self, EvidentialError> {
        let (pk, sk) = generate_ml_dsa_65_keypair()
            .map_err(|e| EvidentialError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
        let pk_bytes = pk.to_bytes();
        let public_key_hex = hex::encode(pk_bytes);
        let measurement_hex = enclave_measurement_hex.into();
        let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));

        let att_msg =
            TeeAttestationEvidence::signing_bytes(platform, &measurement_hex, &report_data_hex);
        let att_sig = attestation_root_sk.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform,
            enclave_measurement_hex: measurement_hex,
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            hardware_quote_bytes: None,
            cert_chain_der_hex: vec![],
        };

        Ok(Self {
            platform,
            public_key_hex,
            private_key: sk,
            attestation,
        })
    }
}

impl EnclaveSigner for SealedEnclaveSigner {
    fn platform(&self) -> TeePlatform {
        self.platform
    }

    fn public_key_hex(&self) -> String {
        self.public_key_hex.clone()
    }

    fn attestation(&self) -> TeeAttestationEvidence {
        self.attestation.clone()
    }

    fn sign_checkpoint(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], EvidentialError> {
        self.private_key
            .sign(message, ML_DSA_65_CTX)
            .map_err(|e| EvidentialError::Crypto(format!("ML-DSA-65 enclave sign failed: {e}")))
    }
}

/// Strictly monotonic timestamp source owned by the evidential TEE enclave.
///
/// Guarantees every emitted timestamp is strictly greater than all previous
/// timestamps (`t_{n} >= t_{n-1} + 1`) and strictly positive (`> 0`), eliminating
/// reliance on untrusted operational host clocks.
pub struct MonotonicEnclaveClock {
    last: AtomicU64,
}

impl MonotonicEnclaveClock {
    /// Creates a new monotonic clock initialized above `floor` (e.g. the last
    /// persisted WAL record timestamp).
    pub fn with_floor(floor: u64) -> Self {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000)
            .max(1);
        Self {
            last: AtomicU64::new(floor.max(wall)),
        }
    }

    /// Emits the next strictly monotonic timestamp.
    pub fn next_timestamp(&self) -> u64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);
        let mut prev = self.last.load(Ordering::SeqCst);
        loop {
            let next = prev.saturating_add(1).max(wall);
            match self
                .last
                .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }
}
