//! Explicit local development / test simulator for [`EvidentialLogClient`].
//!
//! Gated behind `#[cfg(any(test, feature = "local-dev-simulator"))]` and
//! compile-time forbidden in release/production builds.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlDsaSigner};

use crate::client::EvidentialLogClient;
use crate::mmr::{Blake3Mmr, MmrConsistencyProof};
use crate::types::{
    derive_enclave_report_data, EvidentialError, EvidentialReceipt, EvidentialRecord,
    PinnedEnclaveTrust, SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness,
    WitnessCosignature, GENESIS_HASH, ML_DSA_65_CTX,
};

struct SimulatorState {
    records: Vec<EvidentialRecord>,
    mmr: Blake3Mmr,
    next_timestamp: u64,
    latest_checkpoint: Option<SignedCheckpoint>,
}

/// Explicit in-memory remote client simulator for local development and unit
/// tests only. Never compiled into production binaries.
pub struct LocalDevSimulatorClient {
    state: Mutex<SimulatorState>,
    available: AtomicBool,
    signing_key: ml_dsa_65::PrivateKey,
    attestation: TeeAttestationEvidence,
    witness_keys: Vec<(String, SigningKey)>,
    pinned_trust: PinnedEnclaveTrust,
}

impl LocalDevSimulatorClient {
    pub fn new() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("simulated ML-DSA-65 keygen");
        let pk_bytes = pk.into_bytes();
        let pk_hex = hex::encode(pk_bytes);

        let report_data = derive_enclave_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);
        let vector = arkhe_tee::test_fixtures::shared_vectors::valid_intel_tdx_vector(report_data);
        let measurement_hex = vector.measurement.to_hex();
        let attestation = TeeAttestationEvidence {
            schema_version: crate::types::TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vector.hardware_quote),
            issued_at: Some(vector.evaluation_time_unix_secs),
        };

        let witness_keys = vec![
            (
                "sim-witness-1".to_string(),
                SigningKey::from_bytes(&[0x11; 32]),
            ),
            (
                "sim-witness-2".to_string(),
                SigningKey::from_bytes(&[0x22; 32]),
            ),
        ];
        let trusted_witnesses = witness_keys
            .iter()
            .map(|(id, wk)| TrustedWitness {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
            })
            .collect();

        let pinned_trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::IntelTdx,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: pk_hex,
            trusted_witnesses,
            witness_quorum_threshold: 2,
            pinned_vendor_root_certs_der_hex: vec![vector.pinned_root_cert_der_hex],
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
        };

        Self {
            state: Mutex::new(SimulatorState {
                records: Vec::new(),
                mmr: Blake3Mmr::new(),
                next_timestamp: 1_700_000_000,
                latest_checkpoint: None,
            }),
            available: AtomicBool::new(true),
            signing_key: sk,
            attestation,
            witness_keys,
            pinned_trust,
        }
    }

    pub fn new_arc() -> Arc<dyn EvidentialLogClient> {
        Arc::new(Self::new())
    }

    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    /// Simulates network/enclave outage for fail-closed tests.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    fn ensure_available(&self) -> Result<(), EvidentialError> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(EvidentialError::Unavailable(
                "local dev simulator marked unavailable".to_string(),
            ));
        }
        Ok(())
    }
}

impl Default for LocalDevSimulatorClient {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidentialLogClient for LocalDevSimulatorClient {
    fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidentialError> {
        self.ensure_available()?;
        let mut state = self.state.lock().unwrap();
        let index = state.records.len() as u64;
        let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        state.next_timestamp += 1;
        let timestamp = state.next_timestamp;
        let record = EvidentialRecord::build(index, payload, timestamp, prev_hash);

        state.mmr.push(&record.mmr_leaf_bytes());
        state.records.push(record.clone());

        let tree_size = state.mmr.len();
        let mmr_root = state.mmr.root();
        let inclusion_proof = state
            .mmr
            .inclusion_proof(index)
            .map_err(|e| EvidentialError::Crypto(format!("inclusion proof error: {e}")))?;

        let msg = SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, timestamp);
        let sig = self
            .signing_key
            .try_sign(&msg, ML_DSA_65_CTX)
            .map_err(|e| EvidentialError::Crypto(format!("ML-DSA-65 sign failed: {e}")))?;

        let att_digest = self.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&msg, &att_digest);
        let witness_cosignatures = self
            .witness_keys
            .iter()
            .map(|(id, wk)| WitnessCosignature {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
                signature_hex: hex::encode(wk.sign(&witness_msg).to_bytes()),
            })
            .collect();

        let checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(record.hash),
            timestamp,
            public_key_hex: self.pinned_trust.pinned_public_key_hex.clone(),
            signature_hex: hex::encode(sig),
            attestation: self.attestation.clone(),
            witness_cosignatures,
        };
        checkpoint.verify_pinned(&self.pinned_trust)?;
        state.latest_checkpoint = Some(checkpoint.clone());

        Ok(EvidentialReceipt {
            record,
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            inclusion_proof,
            checkpoint,
        })
    }

    fn len(&self) -> Result<usize, EvidentialError> {
        self.ensure_available()?;
        Ok(self.state.lock().unwrap().records.len())
    }

    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        self.ensure_available()?;
        Ok(self.state.lock().unwrap().records.clone())
    }

    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        self.ensure_available()?;
        Ok(self.state.lock().unwrap().latest_checkpoint.clone())
    }

    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidentialError> {
        self.ensure_available()?;
        self.state
            .lock()
            .unwrap()
            .mmr
            .consistency_proof(first_size, second_size)
            .map_err(|e| {
                EvidentialError::Rejected(format!(
                    "cannot prove consistency {first_size} -> {second_size}: {e}"
                ))
            })
    }

    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        self.ensure_available()?;
        Ok(self.pinned_trust.pinned_public_key_hex.clone())
    }
}
