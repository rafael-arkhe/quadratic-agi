//! Shared wire types, TEE hardware attestation verification, pinned checkpoint
//! verification, and witness quorum validation for `arkhe-evidence-client`.

use std::collections::HashSet;

use arkhe_verify_primitives::pqc::{MlDsa65PublicKey, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use der::{referenced::OwnedToRef, Decode, Encode};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey};
use p256::ecdsa::{
    DerSignature as P256DerSignature, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use subtle::ConstantTimeEq;
use x509_cert::Certificate;

use crate::mmr::{
    record_leaf_digest, verify_inclusion_proof_checked, verify_mmr_consistency, Blake3Mmr,
    MmrConsistencyProof, MmrInclusionProof, BLAKE3_LEN,
};

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];
pub const RECORD_HASH_DOMAIN: &[u8] = b"arkhe-evidence/record-hash/v1";
pub const CHECKPOINT_DOMAIN: &[u8] = b"arkhe-evidential/checkpoint/v3-tee-pqc";
pub const ML_DSA_65_CTX: &[u8] = b"arkhe-evidential-v3";
pub const REPORT_DATA_DOMAIN: &[u8] = b"ARKHE-TEE";
pub const ATTESTATION_CHAIN_DOMAIN: &[u8] = b"arkhe-tee/attestation-chain/v1";
pub const WITNESS_COSIGN_DOMAIN: &[u8] = b"arkhe-evidential/witness-cosign/v1";

#[derive(Debug, thiserror::Error)]
pub enum EvidentialError {
    #[error("evidential service unavailable: {0}")]
    Unavailable(String),
    #[error("evidential service rejected write: {0}")]
    Rejected(String),
    #[error("evidential I/O error: {0}")]
    Io(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("chain integrity failure: {0}")]
    ChainIntegrity(String),
    #[error("anchor verification failed: {0}")]
    AnchorMismatch(String),
    #[error("TEE hardware attestation verification failed: {0}")]
    AttestationFailed(String),
    #[error("witness quorum verification failed: {0}")]
    WitnessQuorumFailed(String),
    #[error("SPIFFE workload identity mismatch: {0}")]
    SpiffeIdentityMismatch(String),
    #[error("evidential RPC timed out: {0}")]
    Timeout(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialRecord {
    pub index: u64,
    pub payload: Vec<u8>,
    /// Strictly monotonic timestamp issued by the evidential TEE enclave on receipt.
    pub timestamp: u64,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
    pub record_hash: [u8; 32],
}

impl EvidentialRecord {
    pub fn build(index: u64, payload: Vec<u8>, timestamp: u64, prev_hash: [u8; 32]) -> Self {
        let hash = Self::compute_hash(&prev_hash, &payload);
        let record_hash = Self::compute_record_hash(index, timestamp, &prev_hash, &payload);
        Self {
            index,
            payload,
            timestamp,
            prev_hash,
            hash,
            record_hash,
        }
    }

    pub fn compute_hash(prev_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    pub fn compute_record_hash(
        index: u64,
        timestamp: u64,
        prev_hash: &[u8; 32],
        payload: &[u8],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECORD_HASH_DOMAIN);
        hasher.update(&index.to_be_bytes());
        hasher.update(&timestamp.to_be_bytes());
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    pub fn mmr_leaf_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 8 + 32 + 32 + 32 + 8 + self.payload.len());
        buf.extend_from_slice(&self.index.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.prev_hash);
        buf.extend_from_slice(&self.hash);
        buf.extend_from_slice(&self.record_hash);
        buf.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    pub fn verify_slice(records: &[EvidentialRecord]) -> Result<(), EvidentialError> {
        let mut expected_prev = GENESIS_HASH;
        let mut prev_ts: Option<u64> = None;
        for (pos, rec) in records.iter().enumerate() {
            if rec.index != pos as u64 {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "index mismatch at position {pos}: found {}",
                    rec.index
                )));
            }
            if rec.timestamp == 0 {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "zero timestamp at position {pos}: enclave monotonic clock must be > 0"
                )));
            }
            if let Some(prev) = prev_ts {
                if rec.timestamp <= prev {
                    return Err(EvidentialError::ChainIntegrity(format!(
                        "non-monotonic timestamp at position {pos}: {} <= {prev}",
                        rec.timestamp
                    )));
                }
            }
            if rec.prev_hash != expected_prev {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "broken prev_hash link at position {pos}"
                )));
            }
            if Self::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "payload hash mismatch at position {pos}"
                )));
            }
            if Self::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
                != rec.record_hash
            {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "record_hash mismatch at position {pos}"
                )));
            }
            expected_prev = rec.hash;
            prev_ts = Some(rec.timestamp);
        }
        Ok(())
    }
}

/// Hardware TEE / HSM execution platform hosting the non-exportable `ML-DSA-65` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeePlatform {
    AwsNitroEnclave,
    IntelTdx,
    HsmKms,
    Simulated,
}

impl TeePlatform {
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            TeePlatform::AwsNitroEnclave => b"aws-nitro-enclave",
            TeePlatform::IntelTdx => b"intel-tdx",
            TeePlatform::HsmKms => b"hsm-kms",
            TeePlatform::Simulated => b"simulated-tee",
        }
    }
}

/// Derives the 64-byte TEE `report_data` binding an `ML-DSA-65` public key:
/// `BLAKE3("ARKHE-TEE" || pk_bytes)` zero-padded to 64 bytes.
pub fn derive_enclave_report_data(public_key_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REPORT_DATA_DOMAIN);
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(digest.as_bytes());
    out
}

const MAX_HARDWARE_QUOTE_BYTES: usize = 64 * 1024;
const MAX_CERT_CHAIN_LEN: usize = 8;

/// Intel TDX DCAP Quote v4 layout constants.
const TDX_QUOTE_VERSION: u16 = 4;
const TDX_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
const TDX_TEE_TYPE: u32 = 0x0000_0081;
const TDX_HEADER_LEN: usize = 48;
const TDX_BODY_LEN: usize = 584;
const TDX_SIGNED_LEN: usize = TDX_HEADER_LEN + TDX_BODY_LEN; // 632
const TDX_MRTD_OFFSET: usize = TDX_HEADER_LEN + 136; // 184
const TDX_MRTD_LEN: usize = 48;
const TDX_REPORT_DATA_OFFSET: usize = TDX_HEADER_LEN + 520; // 568
const TDX_QE_REPORT_LEN: usize = 384;
const TDX_QE_REPORT_DATA_OFFSET: usize = 320;

/// Hardware remote attestation evidence binding the enclave measurement (`MRTD`/`PCR0`)
/// and the non-exportable `ML-DSA-65` public key via `report_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestationEvidence {
    pub platform: TeePlatform,
    pub enclave_measurement_hex: String,
    pub report_data_hex: String,
    #[serde(default)]
    pub attestation_chain_sig_hex: String,
    /// Raw hardware TEE quote bytes (e.g., Intel TDX DCAP v4 binary quote).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_quote_bytes: Option<Vec<u8>>,
    /// DER-encoded vendor X.509 certificate chain `[leaf (PCK), intermediate...]` (hex-encoded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain_der_hex: Vec<String>,
}

impl TeeAttestationEvidence {
    /// Canonical bytes signed by the hardware attestation root key.
    pub fn signing_bytes(
        platform: TeePlatform,
        enclave_measurement_hex: &str,
        report_data_hex: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(ATTESTATION_CHAIN_DOMAIN);
        buf.extend_from_slice(&(platform.domain_tag().len() as u64).to_be_bytes());
        buf.extend_from_slice(platform.domain_tag());
        buf.extend_from_slice(&(enclave_measurement_hex.len() as u64).to_be_bytes());
        buf.extend_from_slice(enclave_measurement_hex.as_bytes());
        buf.extend_from_slice(&(report_data_hex.len() as u64).to_be_bytes());
        buf.extend_from_slice(report_data_hex.as_bytes());
        buf
    }

    /// Digest of this attestation evidence, included in witness co-signatures.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&Self::signing_bytes(
            self.platform,
            &self.enclave_measurement_hex,
            &self.report_data_hex,
        ));
        hasher.update(self.attestation_chain_sig_hex.as_bytes());
        if let Some(quote) = &self.hardware_quote_bytes {
            hasher.update(b"hw-quote-v1");
            hasher.update(&(quote.len() as u64).to_be_bytes());
            hasher.update(quote);
        }
        if !self.cert_chain_der_hex.is_empty() {
            hasher.update(b"hw-cert-chain-v1");
            hasher.update(&(self.cert_chain_der_hex.len() as u64).to_be_bytes());
            for cert_hex in &self.cert_chain_der_hex {
                hasher.update(&(cert_hex.len() as u64).to_be_bytes());
                hasher.update(cert_hex.as_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }

    #[cfg(all(feature = "local-dev-simulator", debug_assertions))]
    fn verify_synthetic_chain(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidentialError> {
        let root_vk = decode_ed25519_vk(&trust.attestation_root_public_key_hex).map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid attestation root key: {e}"))
        })?;
        let sig = decode_ed25519_sig(&self.attestation_chain_sig_hex).map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid attestation signature: {e}"))
        })?;

        let msg = Self::signing_bytes(
            self.platform,
            &self.enclave_measurement_hex,
            &self.report_data_hex,
        );
        root_vk.verify(&msg, &sig).map_err(|_| {
            EvidentialError::AttestationFailed(
                "hardware attestation chain signature verification failed".to_string(),
            )
        })
    }

    /// Verifies the hardware attestation chain against the pinned trust anchor
    /// and confirms that `report_data` binds the pinned `ML-DSA-65` public key.
    ///
    /// Synthetic Ed25519 verification is strictly gated behind
    /// `#[cfg(all(feature = "local-dev-simulator", debug_assertions))]`.
    pub fn verify(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidentialError> {
        if self.platform != trust.expected_platform {
            return Err(EvidentialError::AttestationFailed(format!(
                "TEE platform mismatch: expected {:?}, got {:?}",
                trust.expected_platform, self.platform
            )));
        }
        if !self
            .enclave_measurement_hex
            .eq_ignore_ascii_case(&trust.expected_measurement_hex)
        {
            return Err(EvidentialError::AttestationFailed(
                "enclave measurement (MRTD/PCR0) does not match pinned measurement".to_string(),
            ));
        }

        let pinned_pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid pinned public key hex: {e}"))
        })?;
        let expected_report_data_bytes = derive_enclave_report_data(&pinned_pk_bytes);
        let expected_report_data = hex::encode(expected_report_data_bytes);
        if !self
            .report_data_hex
            .eq_ignore_ascii_case(&expected_report_data)
        {
            return Err(EvidentialError::AttestationFailed(
                "attestation report_data does not bind the pinned ML-DSA-65 public key".to_string(),
            ));
        }

        if let Some(quote_bytes) = self.hardware_quote_bytes.as_deref() {
            if self.platform != TeePlatform::IntelTdx {
                return Err(EvidentialError::AttestationFailed(format!(
                    "hardware quote verifier not implemented for {:?}",
                    self.platform
                )));
            }
            let expected_mrtd = hex::decode(&trust.expected_measurement_hex).map_err(|e| {
                EvidentialError::AttestationFailed(format!("invalid expected measurement hex: {e}"))
            })?;
            return verify_intel_tdx_hardware_quote(
                quote_bytes,
                &self.cert_chain_der_hex,
                &trust.pinned_vendor_root_certs_der_hex,
                &expected_report_data_bytes,
                &expected_mrtd,
            );
        }

        #[cfg(all(feature = "local-dev-simulator", debug_assertions))]
        {
            self.verify_synthetic_chain(trust)
        }

        #[cfg(not(all(feature = "local-dev-simulator", debug_assertions)))]
        {
            Err(EvidentialError::AttestationFailed(format!(
                "hardware quote required for {:?}; synthetic Ed25519 attestation rejected",
                self.platform
            )))
        }
    }
}

fn extract_p256_verifying_key(cert: &Certificate) -> Result<P256VerifyingKey, EvidentialError> {
    let spki = cert.tbs_certificate.subject_public_key_info.owned_to_ref();
    let key_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        EvidentialError::AttestationFailed("malformed leaf EC public key bitstring".to_string())
    })?;
    P256VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| {
        EvidentialError::AttestationFailed("invalid P-256 public key in X.509 cert".to_string())
    })
}

fn verify_cert_signed_by(child: &Certificate, issuer: &Certificate) -> Result<(), EvidentialError> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(EvidentialError::AttestationFailed(
            "X.509 certificate issuer does not match parent subject".to_string(),
        ));
    }
    let tbs_der = child.tbs_certificate.to_der().map_err(|_| {
        EvidentialError::AttestationFailed("failed to encode certificate TBS to DER".to_string())
    })?;
    let sig_bytes = child.signature.as_bytes().ok_or_else(|| {
        EvidentialError::AttestationFailed("malformed X.509 signature bitstring".to_string())
    })?;
    let sig = P256DerSignature::from_bytes(sig_bytes).map_err(|_| {
        EvidentialError::AttestationFailed("invalid DER ECDSA P-256 cert signature".to_string())
    })?;
    let issuer_vk = extract_p256_verifying_key(issuer)?;
    issuer_vk.verify(&tbs_der, &sig).map_err(|_| {
        EvidentialError::AttestationFailed("X.509 certificate signature rejected".to_string())
    })
}

fn verify_p256_x509_chain(
    cert_chain_der_hex: &[String],
    pinned_vendor_root_certs_der_hex: &[String],
) -> Result<Certificate, EvidentialError> {
    if cert_chain_der_hex.is_empty() || cert_chain_der_hex.len() > MAX_CERT_CHAIN_LEN {
        return Err(EvidentialError::AttestationFailed(
            "invalid TEE hardware certificate chain length".to_string(),
        ));
    }
    if pinned_vendor_root_certs_der_hex.is_empty() {
        return Err(EvidentialError::AttestationFailed(
            "hardware TEE verification requires pinned vendor root X.509 certificates".to_string(),
        ));
    }

    let mut chain = Vec::with_capacity(cert_chain_der_hex.len());
    for cert_hex in cert_chain_der_hex {
        let der = hex::decode(cert_hex).map_err(|_| {
            EvidentialError::AttestationFailed("invalid TEE certificate DER hex".to_string())
        })?;
        let cert = Certificate::from_der(&der).map_err(|_| {
            EvidentialError::AttestationFailed("malformed TEE X.509 certificate".to_string())
        })?;
        chain.push((der, cert));
    }

    let mut roots = Vec::with_capacity(pinned_vendor_root_certs_der_hex.len());
    for root_hex in pinned_vendor_root_certs_der_hex {
        let der = hex::decode(root_hex).map_err(|_| {
            EvidentialError::AttestationFailed(
                "invalid pinned vendor root certificate DER hex".to_string(),
            )
        })?;
        let cert = Certificate::from_der(&der).map_err(|_| {
            EvidentialError::AttestationFailed(
                "malformed pinned vendor root X.509 certificate".to_string(),
            )
        })?;
        roots.push((der, cert));
    }

    for pair in chain.windows(2) {
        verify_cert_signed_by(&pair[0].1, &pair[1].1)?;
    }

    let (top_der, top_cert) = chain.last().expect("chain non-empty");
    let anchored = roots.iter().any(|(root_der, root_cert)| {
        top_der == root_der || verify_cert_signed_by(top_cert, root_cert).is_ok()
    });
    if !anchored {
        return Err(EvidentialError::AttestationFailed(
            "TEE vendor X.509 certificate chain does not terminate at a pinned root CA".to_string(),
        ));
    }

    Ok(chain.remove(0).1)
}

fn verify_intel_tdx_hardware_quote(
    quote: &[u8],
    cert_chain_der_hex: &[String],
    pinned_vendor_root_certs_der_hex: &[String],
    expected_report_data: &[u8; 64],
    expected_mrtd: &[u8],
) -> Result<(), EvidentialError> {
    if quote.is_empty() || quote.len() > MAX_HARDWARE_QUOTE_BYTES {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX hardware quote outside size bounds".to_string(),
        ));
    }
    if expected_mrtd.len() != TDX_MRTD_LEN {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX MRTD measurement must be 48 bytes".to_string(),
        ));
    }
    const MIN_LEN: usize = TDX_SIGNED_LEN + 4 + 64 + 64 + TDX_QE_REPORT_LEN + 64;
    if quote.len() < MIN_LEN {
        return Err(EvidentialError::AttestationFailed(
            "truncated Intel TDX DCAP quote".to_string(),
        ));
    }

    let leaf_cert = verify_p256_x509_chain(cert_chain_der_hex, pinned_vendor_root_certs_der_hex)?;

    let version = u16::from_le_bytes(quote[0..2].try_into().unwrap());
    let att_key_type = u16::from_le_bytes(quote[2..4].try_into().unwrap());
    let tee_type = u32::from_le_bytes(quote[4..8].try_into().unwrap());
    if version != TDX_QUOTE_VERSION
        || att_key_type != TDX_ATT_KEY_TYPE_ECDSA_P256
        || tee_type != TDX_TEE_TYPE
    {
        return Err(EvidentialError::AttestationFailed(
            "unsupported Intel TDX DCAP quote header".to_string(),
        ));
    }

    let mrtd = &quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + TDX_MRTD_LEN];
    if !bool::from(mrtd.ct_eq(expected_mrtd)) {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX DCAP MRTD measurement mismatch".to_string(),
        ));
    }

    let report_data = &quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64];
    if !bool::from(report_data.ct_eq(expected_report_data.as_slice())) {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX DCAP hardware REPORT_DATA mismatch".to_string(),
        ));
    }

    let sig_data_len = u32::from_le_bytes(
        quote[TDX_SIGNED_LEN..TDX_SIGNED_LEN + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_data_start = TDX_SIGNED_LEN + 4;
    let sig_data_end = sig_data_start.checked_add(sig_data_len).ok_or_else(|| {
        EvidentialError::AttestationFailed("Intel TDX signature data length overflow".to_string())
    })?;
    if sig_data_end > quote.len() || sig_data_len < 64 + 64 + TDX_QE_REPORT_LEN + 64 {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX DCAP signature data out of bounds".to_string(),
        ));
    }

    let sig_data = &quote[sig_data_start..sig_data_end];
    let quote_sig_bytes = &sig_data[0..64];
    let att_key_xy = &sig_data[64..128];
    let qe_report = &sig_data[128..128 + TDX_QE_REPORT_LEN];
    let qe_report_sig_bytes = &sig_data[128 + TDX_QE_REPORT_LEN..128 + TDX_QE_REPORT_LEN + 64];
    let qe_auth_data = &sig_data[128 + TDX_QE_REPORT_LEN + 64..];

    // 1. Verify QE report signature under PCK leaf certificate.
    let pck_vk = extract_p256_verifying_key(&leaf_cert)?;
    let qe_sig = P256Signature::from_slice(qe_report_sig_bytes).map_err(|_| {
        EvidentialError::AttestationFailed("malformed Intel TDX QE report signature".to_string())
    })?;
    pck_vk.verify(qe_report, &qe_sig).map_err(|_| {
        EvidentialError::AttestationFailed("Intel TDX PCK QE report signature rejected".to_string())
    })?;

    // 2. Verify QE report binds the attestation key via SHA-256(att_key || qe_auth_data).
    let mut binding_hasher = Sha256::new();
    binding_hasher.update(att_key_xy);
    binding_hasher.update(qe_auth_data);
    let expected_qe_binding: [u8; 32] = binding_hasher.finalize().into();
    let qe_report_data = &qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32];
    if !bool::from(qe_report_data.ct_eq(expected_qe_binding.as_slice())) {
        return Err(EvidentialError::AttestationFailed(
            "Intel TDX QE report does not bind attestation key".to_string(),
        ));
    }

    // 3. Verify ECDSA P-256 quote signature over Header || TD Report Body using attestation key.
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..65].copy_from_slice(att_key_xy);
    let att_vk = P256VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| {
        EvidentialError::AttestationFailed(
            "invalid Intel TDX attestation P-256 public key".to_string(),
        )
    })?;
    let quote_sig = P256Signature::from_slice(quote_sig_bytes).map_err(|_| {
        EvidentialError::AttestationFailed("malformed Intel TDX quote signature".to_string())
    })?;
    att_vk
        .verify(&quote[..TDX_SIGNED_LEN], &quote_sig)
        .map_err(|_| {
            EvidentialError::AttestationFailed(
                "Intel TDX DCAP quote signature rejected".to_string(),
            )
        })
}

/// Independent witness co-signature over a checkpoint and its TEE attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl WitnessCosignature {
    pub fn signing_bytes(
        checkpoint_signing_bytes: &[u8],
        attestation_digest: &[u8; 32],
    ) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(WITNESS_COSIGN_DOMAIN.len() + checkpoint_signing_bytes.len() + 32);
        buf.extend_from_slice(WITNESS_COSIGN_DOMAIN);
        buf.extend_from_slice(checkpoint_signing_bytes);
        buf.extend_from_slice(attestation_digest);
        buf
    }
}

/// Configured trusted external witness identity and pinned Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWitness {
    pub witness_id: String,
    pub public_key_hex: String,
}

/// Out-of-band pinned trust policy required to verify every [`SignedCheckpoint`].
///
/// Clients NEVER trust `SignedCheckpoint.public_key_hex` on its own; they always
/// verify against this pinned hardware attestation root, measurement, `ML-DSA-65`
/// public key, and witness quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedEnclaveTrust {
    pub expected_platform: TeePlatform,
    pub expected_measurement_hex: String,
    #[serde(default)]
    pub attestation_root_public_key_hex: String,
    pub pinned_public_key_hex: String,
    pub trusted_witnesses: Vec<TrustedWitness>,
    pub witness_quorum_threshold: usize,
    /// Pinned vendor root CA DER certificates (e.g., Intel SGX/TDX Root CA), hex-encoded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_vendor_root_certs_der_hex: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub tree_size: u64,
    pub mmr_root_hex: String,
    pub latest_record_hash_hex: String,
    /// Strictly monotonic timestamp emitted by the evidential TEE enclave.
    pub timestamp: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub attestation: TeeAttestationEvidence,
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

impl SignedCheckpoint {
    pub fn signing_bytes(
        tree_size: u64,
        mmr_root: &[u8; BLAKE3_LEN],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + 32 + 32 + 8);
        buf.extend_from_slice(CHECKPOINT_DOMAIN);
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(mmr_root);
        buf.extend_from_slice(latest_record_hash);
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    /// Verifies the `ML-DSA-65` signature and hardware attestation against the
    /// pinned enclave trust policy, without requiring witness co-signatures yet.
    /// Used by witnesses before issuing their co-signature.
    pub fn verify_enclave_signature_pinned(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Vec<u8>, EvidentialError> {
        if self.timestamp == 0 {
            return Err(EvidentialError::Crypto(
                "checkpoint timestamp must be strictly positive (enclave monotonic clock)"
                    .to_string(),
            ));
        }

        // 1. Verify hardware attestation chain & measurement & report_data binding.
        self.attestation.verify(trust)?;

        // 2. Reject any checkpoint whose embedded public key differs from the pinned key.
        if self.public_key_hex != trust.pinned_public_key_hex {
            return Err(EvidentialError::Crypto(
                "checkpoint public_key_hex does not match pinned enclave ML-DSA-65 public key"
                    .to_string(),
            ));
        }

        // 3. Verify ML-DSA-65 signature using ONLY the pinned public key.
        let pk_bytes = hex::decode(&trust.pinned_public_key_hex)
            .map_err(|e| EvidentialError::Crypto(format!("invalid pinned public key hex: {e}")))?;
        if pk_bytes.len() != ML_DSA_65_PK_LEN {
            return Err(EvidentialError::Crypto(
                "invalid ML-DSA-65 public key len".to_string(),
            ));
        }
        let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
            .map_err(|e| EvidentialError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| EvidentialError::Crypto(format!("invalid signature hex: {e}")))?;
        if sig_bytes.len() != ML_DSA_65_SIG_LEN {
            return Err(EvidentialError::Crypto(
                "invalid ML-DSA-65 signature len".to_string(),
            ));
        }

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;
        let msg = Self::signing_bytes(self.tree_size, &mmr_root, &latest_hash, self.timestamp);

        if pk.verify(&msg, &sig_bytes, ML_DSA_65_CTX).is_err() {
            return Err(EvidentialError::Crypto(
                "ML-DSA-65 checkpoint signature verification failed against pinned key".to_string(),
            ));
        }
        Ok(msg)
    }

    /// Full pinned verification:
    /// 1. Hardware TEE attestation chain + measurement + `report_data` binding.
    /// 2. Pinned `ML-DSA-65` public key match + signature verification.
    /// 3. Remote witness quorum co-signature verification (`>= witness_quorum_threshold`
    ///    distinct trusted witnesses).
    pub fn verify_pinned(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidentialError> {
        let msg = self.verify_enclave_signature_pinned(trust)?;

        if trust.witness_quorum_threshold == 0 {
            return Err(EvidentialError::WitnessQuorumFailed(
                "witness_quorum_threshold must be >= 1".to_string(),
            ));
        }

        let attestation_digest = self.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&msg, &attestation_digest);

        let mut verified_witnesses = HashSet::new();
        for cosig in &self.witness_cosignatures {
            let Some(trusted) = trust
                .trusted_witnesses
                .iter()
                .find(|w| w.witness_id == cosig.witness_id)
            else {
                continue;
            };
            if cosig.public_key_hex != trusted.public_key_hex {
                continue;
            }
            let Ok(vk) = decode_ed25519_vk(&trusted.public_key_hex) else {
                continue;
            };
            let Ok(sig) = decode_ed25519_sig(&cosig.signature_hex) else {
                continue;
            };
            if vk.verify(&witness_msg, &sig).is_ok() {
                verified_witnesses.insert(trusted.witness_id.clone());
            }
        }

        if verified_witnesses.len() < trust.witness_quorum_threshold {
            return Err(EvidentialError::WitnessQuorumFailed(format!(
                "insufficient witness quorum: verified {} < required {}",
                verified_witnesses.len(),
                trust.witness_quorum_threshold
            )));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialReceipt {
    pub record: EvidentialRecord,
    pub tree_size: u64,
    pub mmr_root_hex: String,
    pub inclusion_proof: MmrInclusionProof,
    pub checkpoint: SignedCheckpoint,
}

impl EvidentialReceipt {
    /// Verifies record integrity, receipt-to-checkpoint consistency, and the
    /// `AKG-MMR-v2` inclusion proof against the embedded checkpoint.
    ///
    /// Supports both single-record commits (`index + 1 == tree_size`, checking
    /// `checkpoint.latest_record_hash_hex`) and group-commit batches
    /// (`index + 1 < tree_size`).
    pub fn verify_inclusion(&self) -> Result<(), EvidentialError> {
        if self.record.timestamp == 0 {
            return Err(EvidentialError::ChainIntegrity(
                "enclave returned zero timestamp".to_string(),
            ));
        }

        let expected_hash =
            EvidentialRecord::compute_hash(&self.record.prev_hash, &self.record.payload);
        if !bool::from(expected_hash.ct_eq(&self.record.hash)) {
            return Err(EvidentialError::ChainIntegrity(
                "receipt record hash does not match recomputed payload hash".to_string(),
            ));
        }

        let expected_record_hash = EvidentialRecord::compute_record_hash(
            self.record.index,
            self.record.timestamp,
            &self.record.prev_hash,
            &self.record.payload,
        );
        if !bool::from(expected_record_hash.ct_eq(&self.record.record_hash)) {
            return Err(EvidentialError::ChainIntegrity(
                "receipt record_hash does not match recomputed domain-separated hash".to_string(),
            ));
        }

        if self.tree_size != self.checkpoint.tree_size {
            return Err(EvidentialError::ChainIntegrity(format!(
                "receipt tree_size ({}) disagrees with checkpoint tree_size ({})",
                self.tree_size, self.checkpoint.tree_size
            )));
        }

        if self.mmr_root_hex != self.checkpoint.mmr_root_hex {
            return Err(EvidentialError::ChainIntegrity(
                "receipt mmr_root_hex disagrees with checkpoint mmr_root_hex".to_string(),
            ));
        }

        if self.record.index >= self.checkpoint.tree_size {
            return Err(EvidentialError::ChainIntegrity(format!(
                "record index ({}) is out of bounds for checkpoint tree_size ({})",
                self.record.index, self.checkpoint.tree_size
            )));
        }

        if self.inclusion_proof.leaf_index != self.record.index {
            return Err(EvidentialError::ChainIntegrity(format!(
                "inclusion proof leaf_index ({}) disagrees with record index ({})",
                self.inclusion_proof.leaf_index, self.record.index
            )));
        }

        if self.inclusion_proof.total_leaves != self.checkpoint.tree_size {
            return Err(EvidentialError::ChainIntegrity(format!(
                "inclusion proof total_leaves ({}) disagrees with checkpoint tree_size ({})",
                self.inclusion_proof.total_leaves, self.checkpoint.tree_size
            )));
        }

        if self.record.index.checked_add(1) == Some(self.checkpoint.tree_size) {
            let expected_latest_hex = hex::encode(self.record.hash);
            if !bool::from(
                expected_latest_hex
                    .as_bytes()
                    .ct_eq(self.checkpoint.latest_record_hash_hex.as_bytes()),
            ) {
                return Err(EvidentialError::ChainIntegrity(
                    "latest record hash disagrees with checkpoint.latest_record_hash_hex"
                        .to_string(),
                ));
            }
        }

        let leaf_digest = record_leaf_digest(&self.record.mmr_leaf_bytes());
        let expected_root = decode_32(&self.checkpoint.mmr_root_hex)?;
        verify_inclusion_proof_checked(&leaf_digest, &self.inclusion_proof, &expected_root)
            .map_err(|e| {
                EvidentialError::ChainIntegrity(format!(
                    "MMR inclusion proof verification failed: {e}"
                ))
            })?;

        Ok(())
    }

    /// Full receipt verification against the submitted `expected_payload` and
    /// pinned enclave trust policy [`PinnedEnclaveTrust`].
    pub fn verify(
        &self,
        expected_payload: &[u8],
        trust: &PinnedEnclaveTrust,
    ) -> Result<(), EvidentialError> {
        self.checkpoint.verify_pinned(trust)?;

        if self.record.timestamp == 0 {
            return Err(EvidentialError::ChainIntegrity(
                "enclave returned zero timestamp".to_string(),
            ));
        }

        if !bool::from(self.record.payload.as_slice().ct_eq(expected_payload)) {
            return Err(EvidentialError::ChainIntegrity(
                "receipt record payload does not match submitted payload".to_string(),
            ));
        }

        self.verify_inclusion()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum RpcRequest {
    /// Append payload — timestamp is issued monotonically by the TEE enclave on receipt.
    Append {
        payload: Vec<u8>,
    },
    Len,
    AllRecords,
    LatestCheckpoint,
    ConsistencyProof {
        first_size: u64,
        second_size: u64,
    },
    PublicKeyHex,
}

#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum RpcResponse {
    Receipt(EvidentialReceipt),
    Len(usize),
    Records(Vec<EvidentialRecord>),
    Checkpoint(Option<SignedCheckpoint>),
    ConsistencyProof(MmrConsistencyProof),
    PublicKeyHex(String),
    Err(String),
}

pub fn verify_records_against_anchor(
    records: &[EvidentialRecord],
    anchored: &SignedCheckpoint,
    trust: &PinnedEnclaveTrust,
    consistency_proof: Option<&MmrConsistencyProof>,
) -> Result<(), EvidentialError> {
    anchored.verify_pinned(trust)?;
    EvidentialRecord::verify_slice(records)?;

    let current_size = records.len() as u64;
    if current_size < anchored.tree_size {
        return Err(EvidentialError::AnchorMismatch(format!(
            "log truncated/dropped records: {} < {}",
            current_size, anchored.tree_size
        )));
    }

    let mut mmr = Blake3Mmr::new();
    for rec in records {
        mmr.push(&rec.mmr_leaf_bytes());
    }

    let anchored_root = decode_32(&anchored.mmr_root_hex)?;
    let prefix_root = mmr.root_at(anchored.tree_size);
    if prefix_root != anchored_root {
        return Err(EvidentialError::AnchorMismatch(
            "prefix MMR root disagrees with externally anchored checkpoint".to_string(),
        ));
    }

    if anchored.tree_size > 0 {
        let anchored_record = &records[(anchored.tree_size - 1) as usize];
        let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
        if anchored_record.hash != expected_hash {
            return Err(EvidentialError::AnchorMismatch(
                "record hash at anchored tree_size disagrees with checkpoint".to_string(),
            ));
        }
    }

    if let Some(proof) = consistency_proof {
        let current_root = mmr.root();
        if proof.old_size != anchored.tree_size
            || proof.new_size != current_size
            || !verify_mmr_consistency(&anchored_root, &current_root, proof)
        {
            return Err(EvidentialError::AnchorMismatch(
                "MMR consistency proof failed".to_string(),
            ));
        }
    }

    Ok(())
}

pub fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidentialError> {
    let bytes =
        hex::decode(hex_str).map_err(|e| EvidentialError::Crypto(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| EvidentialError::Crypto("expected 32-byte digest".to_string()))
}

fn decode_ed25519_vk(hex_str: &str) -> Result<VerifyingKey, EvidentialError> {
    let bytes = decode_32(hex_str)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| EvidentialError::Crypto(format!("invalid Ed25519 public key: {e}")))
}

fn decode_ed25519_sig(hex_str: &str) -> Result<Ed25519Signature, EvidentialError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| EvidentialError::Crypto(format!("invalid signature hex: {e}")))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| EvidentialError::Crypto("expected 64-byte Ed25519 signature".to_string()))?;
    Ok(Ed25519Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as Ed25519Signer;
    #[cfg(not(all(feature = "local-dev-simulator", debug_assertions)))]
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::pkcs8::EncodePrivateKey;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    };

    fn build_tdx_quote(
        mrtd: &[u8; 48],
        report_data: &[u8; 64],
        att_sk: &P256SigningKey,
        pck_sk: &P256SigningKey,
    ) -> Vec<u8> {
        let mut quote = vec![0u8; TDX_SIGNED_LEN];
        quote[0..2].copy_from_slice(&TDX_QUOTE_VERSION.to_le_bytes());
        quote[2..4].copy_from_slice(&TDX_ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
        quote[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
        quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + TDX_MRTD_LEN].copy_from_slice(mrtd);
        quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64].copy_from_slice(report_data);

        let quote_sig: P256Signature = att_sk.sign(&quote[..TDX_SIGNED_LEN]);
        let att_point = att_sk.verifying_key().to_encoded_point(false);
        let att_xy = &att_point.as_bytes()[1..65];

        let mut qe_report = vec![0u8; TDX_QE_REPORT_LEN];
        let qe_binding: [u8; 32] = Sha256::digest(att_xy).into();
        qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32]
            .copy_from_slice(&qe_binding);
        let qe_sig: P256Signature = pck_sk.sign(&qe_report);

        let mut sig_data = Vec::with_capacity(64 + 64 + TDX_QE_REPORT_LEN + 64);
        sig_data.extend_from_slice(&quote_sig.to_bytes());
        sig_data.extend_from_slice(att_xy);
        sig_data.extend_from_slice(&qe_report);
        sig_data.extend_from_slice(&qe_sig.to_bytes());

        quote.extend_from_slice(&(sig_data.len() as u32).to_le_bytes());
        quote.extend_from_slice(&sig_data);
        quote
    }

    fn rcgen_p256_keypair(sk: &P256SigningKey) -> KeyPair {
        let secret = p256::SecretKey::from(sk);
        let pkcs8 = secret.to_pkcs8_der().expect("pkcs8");
        KeyPair::from_der_and_sign_algo(
            &rustls_pki_types::PrivateKeyDer::Pkcs8(pkcs8.as_bytes().to_vec().into()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .expect("rcgen p256 keypair")
    }

    fn build_p256_vendor_chain() -> (Vec<u8>, Vec<u8>, Vec<u8>, P256SigningKey) {
        let root_sk = P256SigningKey::from_bytes(&[0x41u8; 32].into()).unwrap();
        let inter_sk = P256SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let pck_sk = P256SigningKey::from_bytes(&[0x43u8; 32].into()).unwrap();

        let root_kp = rcgen_p256_keypair(&root_sk);
        let inter_kp = rcgen_p256_keypair(&inter_sk);
        let pck_kp = rcgen_p256_keypair(&pck_sk);

        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Intel SGX Root CA");
        let root_cert = root_params.self_signed(&root_kp).unwrap();

        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "Intel PCK Processor CA");
        let inter_cert = inter_params
            .signed_by(&inter_kp, &root_cert, &root_kp)
            .unwrap();

        let mut pck_params = CertificateParams::default();
        pck_params
            .distinguished_name
            .push(DnType::CommonName, "Intel PCK Leaf");
        let pck_cert = pck_params
            .signed_by(&pck_kp, &inter_cert, &inter_kp)
            .unwrap();

        (
            root_cert.der().to_vec(),
            inter_cert.der().to_vec(),
            pck_cert.der().to_vec(),
            pck_sk,
        )
    }

    #[cfg(not(all(feature = "local-dev-simulator", debug_assertions)))]
    #[test]
    fn rejects_ed25519_only_attestations_without_local_dev_simulator() {
        let pk_bytes = [0x11u8; 64];
        let pk_hex = hex::encode(pk_bytes);
        let root_sk = Ed25519SigningKey::from_bytes(&[0x55; 32]);
        let root_pk_hex = hex::encode(root_sk.verifying_key().to_bytes());
        let measurement_hex = hex::encode([0xAAu8; 48]);
        let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));

        for platform in [
            TeePlatform::Simulated,
            TeePlatform::AwsNitroEnclave,
            TeePlatform::HsmKms,
            TeePlatform::IntelTdx,
        ] {
            let msg =
                TeeAttestationEvidence::signing_bytes(platform, &measurement_hex, &report_data_hex);
            let sig = root_sk.sign(&msg);
            let evidence = TeeAttestationEvidence {
                platform,
                enclave_measurement_hex: measurement_hex.clone(),
                report_data_hex: report_data_hex.clone(),
                attestation_chain_sig_hex: hex::encode(sig.to_bytes()),
                hardware_quote_bytes: None,
                cert_chain_der_hex: vec![],
            };
            let trust = PinnedEnclaveTrust {
                expected_platform: platform,
                expected_measurement_hex: measurement_hex.clone(),
                attestation_root_public_key_hex: root_pk_hex.clone(),
                pinned_public_key_hex: pk_hex.clone(),
                trusted_witnesses: vec![],
                witness_quorum_threshold: 1,
                pinned_vendor_root_certs_der_hex: vec![],
            };

            let err = evidence
                .verify(&trust)
                .expect_err("Ed25519-only attestation must be rejected");
            assert!(matches!(err, EvidentialError::AttestationFailed(_)));
        }
    }

    #[test]
    fn verifies_valid_intel_tdx_hardware_quote_and_rejects_tampered_mrtd_suffix() {
        let (root_der, inter_der, pck_der, pck_sk) = build_p256_vendor_chain();
        let att_sk = P256SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let pk_bytes = [0x22u8; 64];
        let pk_hex = hex::encode(pk_bytes);
        let mrtd = [0x9Au8; 48];
        let mrtd_hex = hex::encode(mrtd);
        let report_data = derive_enclave_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);

        let quote = build_tdx_quote(&mrtd, &report_data, &att_sk, &pck_sk);

        let evidence = TeeAttestationEvidence {
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: mrtd_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: String::new(),
            hardware_quote_bytes: Some(quote.clone()),
            cert_chain_der_hex: vec![hex::encode(&pck_der), hex::encode(&inter_der)],
        };
        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::IntelTdx,
            expected_measurement_hex: mrtd_hex,
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: pk_hex,
            trusted_witnesses: vec![],
            witness_quorum_threshold: 1,
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&root_der)],
        };

        evidence
            .verify(&trust)
            .expect("valid Intel TDX DCAP hardware quote must verify");

        // Flipping a byte in the 16-byte MRTD suffix (bytes 32..47) must fail.
        let mut tampered_mrtd = mrtd;
        tampered_mrtd[47] ^= 0x01;
        let forged_quote = build_tdx_quote(&tampered_mrtd, &report_data, &att_sk, &pck_sk);
        let mut forged = evidence.clone();
        forged.hardware_quote_bytes = Some(forged_quote);
        assert!(matches!(
            forged.verify(&trust),
            Err(EvidentialError::AttestationFailed(_))
        ));

        // Untrusted vendor root CA must fail.
        let rogue_sk = P256SigningKey::from_bytes(&[0x99u8; 32].into()).unwrap();
        let rogue_kp = rcgen_p256_keypair(&rogue_sk);
        let mut rogue_params = CertificateParams::default();
        rogue_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        rogue_params
            .distinguished_name
            .push(DnType::CommonName, "Rogue Root CA");
        let rogue_cert = rogue_params.self_signed(&rogue_kp).unwrap();
        let mut wrong_trust = trust.clone();
        wrong_trust.pinned_vendor_root_certs_der_hex = vec![hex::encode(rogue_cert.der())];
        assert!(matches!(
            evidence.verify(&wrong_trust),
            Err(EvidentialError::AttestationFailed(_))
        ));
    }
}
