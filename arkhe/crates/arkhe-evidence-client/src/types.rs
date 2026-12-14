//! Shared wire types, TEE hardware attestation verification, pinned checkpoint
//! verification, and witness quorum validation for `arkhe-evidence-client`.

use std::collections::HashSet;

use ed25519_dalek::{Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as MlDsaVerifier};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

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

/// Current wire schema version for [`TeeAttestationEvidence`].
pub const TEE_ATTESTATION_SCHEMA_VERSION: u32 = 2;

fn default_attestation_schema_version() -> u32 {
    TEE_ATTESTATION_SCHEMA_VERSION
}

/// Hardware TEE / HSM execution platform hosting the non-exportable `ML-DSA-65` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeePlatform {
    AwsNitroEnclave,
    IntelTdx,
    AmdSevSnp,
    HsmKms,
    Simulated,
}

impl TeePlatform {
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            TeePlatform::AwsNitroEnclave => b"aws-nitro-enclave",
            TeePlatform::IntelTdx => b"intel-tdx",
            TeePlatform::AmdSevSnp => b"amd-sev-snp",
            TeePlatform::HsmKms => b"hsm-kms",
            TeePlatform::Simulated => b"simulated-tee",
        }
    }

    pub fn to_hardware_platform(self) -> Result<arkhe_tee::TeePlatform, EvidentialError> {
        match self {
            TeePlatform::IntelTdx => Ok(arkhe_tee::TeePlatform::IntelTdx),
            TeePlatform::AmdSevSnp => Ok(arkhe_tee::TeePlatform::AmdSevSnp),
            other => Err(EvidentialError::AttestationFailed(format!(
                "unsupported TEE platform for hardware quote verification: {other:?}"
            ))),
        }
    }
}

/// Derives the 64-byte TEE `report_data` binding an `ML-DSA-65` public key:
/// `BLAKE3("ARKHE-TEE" || pk_bytes)` zero-padded to 64 bytes.
pub fn derive_enclave_report_data(public_key_bytes: &[u8]) -> [u8; 64] {
    arkhe_tee::derive_report_data(public_key_bytes)
}

/// Hardware remote attestation evidence binding the 48-byte enclave measurement (`MRTD` / `MEASUREMENT`)
/// and the non-exportable `ML-DSA-65` public key via `report_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestationEvidence {
    #[serde(default = "default_attestation_schema_version")]
    pub schema_version: u32,
    pub platform: TeePlatform,
    pub enclave_measurement_hex: String,
    pub report_data_hex: String,
    #[serde(default)]
    pub attestation_chain_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_quote_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_quote: Option<arkhe_tee::TeeHardwareQuote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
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
        if let Some(quote) = &self.tdx_quote_bytes {
            hasher.update(b"tdx-quote-v1");
            hasher.update(&(quote.len() as u64).to_be_bytes());
            hasher.update(quote);
        }
        if let Some(hw) = &self.hardware_quote {
            hasher.update(b"hw-quote-v2");
            hasher.update(&(hw.quote_bytes_hex.len() as u64).to_be_bytes());
            hasher.update(hw.quote_bytes_hex.as_bytes());
            hasher.update(&(hw.cert_chain_der_hex.len() as u64).to_be_bytes());
            for cert in &hw.cert_chain_der_hex {
                hasher.update(&(cert.len() as u64).to_be_bytes());
                hasher.update(cert.as_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// Verifies the hardware attestation quote via `arkhe-tee` against the pinned trust anchor
    /// and confirms full 48-byte measurement and `report_data` binding.
    ///
    /// Fails closed whenever a hardware quote is absent or the platform is unsupported.
    pub fn verify(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidentialError> {
        if self.platform != trust.expected_platform {
            return Err(EvidentialError::AttestationFailed(format!(
                "TEE platform mismatch: expected {:?}, got {:?}",
                trust.expected_platform, self.platform
            )));
        }
        let hw_platform = self.platform.to_hardware_platform()?;

        let expected_measurement = arkhe_tee::TeeMeasurement::from_hex_for_platform(
            hw_platform,
            &trust.expected_measurement_hex,
        )
        .map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid pinned measurement: {e}"))
        })?;
        let observed_measurement = arkhe_tee::TeeMeasurement::from_hex_for_platform(
            hw_platform,
            &self.enclave_measurement_hex,
        )
        .map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid enclave measurement: {e}"))
        })?;
        if !expected_measurement.ct_eq_bytes(observed_measurement.as_bytes()) {
            return Err(EvidentialError::AttestationFailed(
                "48-byte enclave measurement (MRTD/MEASUREMENT) does not match pinned measurement"
                    .to_string(),
            ));
        }

        let pinned_pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidentialError::AttestationFailed(format!("invalid pinned public key hex: {e}"))
        })?;
        let expected_report_data = derive_enclave_report_data(&pinned_pk_bytes);
        let expected_report_data_hex = hex::encode(expected_report_data);
        if !self
            .report_data_hex
            .eq_ignore_ascii_case(&expected_report_data_hex)
        {
            return Err(EvidentialError::AttestationFailed(
                "attestation report_data does not bind the pinned ML-DSA-65 public key".to_string(),
            ));
        }

        if let Some(raw_quote) = self.tdx_quote_bytes.as_deref() {
            if hw_platform != arkhe_tee::TeePlatform::IntelTdx {
                return Err(EvidentialError::AttestationFailed(
                    "tdx_quote_bytes is only valid for IntelTdx".to_string(),
                ));
            }
            let meta = arkhe_tee::parse_tdx_quote(raw_quote).map_err(|e| {
                EvidentialError::AttestationFailed(format!("TDX quote parse failed: {e}"))
            })?;
            if !expected_measurement.ct_eq_bytes(meta.mr_td.as_bytes()) {
                return Err(EvidentialError::AttestationFailed(
                    "TDX quote 48-byte MRTD does not match pinned measurement".to_string(),
                ));
            }
            if !meta.report_data_matches(&pinned_pk_bytes) {
                return Err(EvidentialError::AttestationFailed(
                    "TDX quote report_data does not bind pinned ML-DSA-65 public key".to_string(),
                ));
            }
            let pccs_url = trust
                .tdx_pccs_url
                .as_deref()
                .unwrap_or(arkhe_tee::verifier::DEFAULT_PCCS_URL);
            let cache_dir = trust
                .tdx_collateral_cache_dir
                .as_ref()
                .map(std::path::PathBuf::from);
            let ttl = trust
                .tdx_collateral_ttl_secs
                .map(std::time::Duration::from_secs)
                .unwrap_or(arkhe_tee::DEFAULT_COLLATERAL_TTL);
            let timeout = if trust.tdx_offline_cache_only {
                std::time::Duration::ZERO
            } else {
                arkhe_tee::verifier::DEFAULT_NETWORK_TIMEOUT
            };
            let verifier = arkhe_tee::TdxVerifier::new(pccs_url, cache_dir, ttl, timeout)
                .with_collateral_policy(arkhe_tee::CollateralPolicy::FailClosedOnStale);
            verifier
                .verify_with_claim(raw_quote, &pinned_pk_bytes)
                .map_err(|e| {
                    EvidentialError::AttestationFailed(format!("TDX DCAP verification failed: {e}"))
                })?;
            return Ok(());
        }

        if let Some(hw_quote) = self.hardware_quote.as_ref() {
            let eval_time = self.issued_at.ok_or_else(|| {
                EvidentialError::AttestationFailed(
                    "issued_at timestamp required for offline TEE X.509 chain verification"
                        .to_string(),
                )
            })?;
            arkhe_tee::verify_offline_hardware_quote(
                hw_platform,
                hw_quote,
                &trust.pinned_vendor_root_certs_der_hex,
                &expected_measurement,
                &expected_report_data,
                eval_time,
            )
            .map_err(|e| EvidentialError::AttestationFailed(e.to_string()))?;
            return Ok(());
        }

        Err(EvidentialError::AttestationFailed(
            "hardware TEE quote required (`tdx_quote_bytes` or `hardware_quote`); synthetic Ed25519 fallback removed"
                .to_string(),
        ))
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_vendor_root_certs_der_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_pccs_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_collateral_cache_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_collateral_ttl_secs: Option<u64>,
    #[serde(default)]
    pub tdx_offline_cache_only: bool,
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
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
            .try_into()
            .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 public key len".to_string()))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| EvidentialError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| EvidentialError::Crypto(format!("invalid signature hex: {e}")))?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
            .try_into()
            .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 signature len".to_string()))?;

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;
        let msg = Self::signing_bytes(self.tree_size, &mmr_root, &latest_hash, self.timestamp);

        if !pk.verify(&msg, &sig_arr, ML_DSA_65_CTX) {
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
    use arkhe_tee::test_fixtures::shared_vectors::{
        tamper_last_16_bytes, valid_amd_sev_snp_vector, valid_intel_tdx_vector,
    };

    fn trust_from_vector(
        platform: TeePlatform,
        pk_bytes: &[u8],
        measurement_hex: String,
        pinned_root_hex: String,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: platform,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: hex::encode(pk_bytes),
            trusted_witnesses: vec![],
            witness_quorum_threshold: 0,
            pinned_vendor_root_certs_der_hex: vec![pinned_root_hex],
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
        }
    }

    #[test]
    fn shared_vector_verifies_intel_tdx_48_byte_mrtd_and_rejects_tampered_16_byte_suffix() {
        let pk_bytes = [0x21u8; 32];
        let report_data = derive_enclave_report_data(&pk_bytes);
        let vec = valid_intel_tdx_vector(report_data);

        let att = TeeAttestationEvidence {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: vec.measurement.to_hex(),
            report_data_hex: hex::encode(report_data),
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vec.hardware_quote.clone()),
            issued_at: Some(vec.evaluation_time_unix_secs),
        };
        let trust = trust_from_vector(
            TeePlatform::IntelTdx,
            &pk_bytes,
            vec.measurement.to_hex(),
            vec.pinned_root_cert_der_hex.clone(),
        );
        att.verify(&trust)
            .expect("valid 48-byte Intel TDX hardware quote must verify");

        // Tamper last 16 bytes of MRTD: must fail closed.
        let tampered = tamper_last_16_bytes(&vec.measurement);
        let mut bad_trust = trust.clone();
        bad_trust.expected_measurement_hex = tampered.to_hex();
        let mut bad_att = att.clone();
        bad_att.enclave_measurement_hex = tampered.to_hex();
        assert!(bad_att.verify(&bad_trust).is_err());

        // Synthetic stub without hardware quote: must fail closed.
        let mut stub = att.clone();
        stub.hardware_quote = None;
        assert!(stub.verify(&trust).is_err());
    }

    #[test]
    fn shared_vector_verifies_amd_sev_snp_48_byte_measurement_and_rejects_tampered_suffix() {
        let pk_bytes = [0x33u8; 32];
        let report_data = derive_enclave_report_data(&pk_bytes);
        let vec = valid_amd_sev_snp_vector(report_data);

        let att = TeeAttestationEvidence {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::AmdSevSnp,
            enclave_measurement_hex: vec.measurement.to_hex(),
            report_data_hex: hex::encode(report_data),
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vec.hardware_quote.clone()),
            issued_at: Some(vec.evaluation_time_unix_secs),
        };
        let trust = trust_from_vector(
            TeePlatform::AmdSevSnp,
            &pk_bytes,
            vec.measurement.to_hex(),
            vec.pinned_root_cert_der_hex.clone(),
        );
        att.verify(&trust)
            .expect("valid 48-byte AMD SEV-SNP hardware quote must verify");

        let tampered = tamper_last_16_bytes(&vec.measurement);
        let mut bad_trust = trust.clone();
        bad_trust.expected_measurement_hex = tampered.to_hex();
        let mut bad_att = att.clone();
        bad_att.enclave_measurement_hex = tampered.to_hex();
        assert!(bad_att.verify(&bad_trust).is_err());
    }
}
