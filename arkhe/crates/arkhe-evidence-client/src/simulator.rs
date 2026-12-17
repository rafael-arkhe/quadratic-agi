//! Simulador local explícito de desenvolvimento/teste para [`EvidentialLogClient`].
//!
//! Restrito a `#[cfg(any(test, feature = "local-dev-simulator"))]` e proibido em
//! tempo de compilação em compilações de produção/release.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arkhe_pqc_core::ml_dsa_65::{generate_ml_dsa_65_keypair, MlDsa65PrivateKey};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};

use arkhe_evidence_verify::{
    record_leaf_digest, Blake3Mmr, MmrConsistencyProof, VerifiedReceipt, PROFILE_ID,
};

use crate::client::EvidentialLogClient;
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

/// Simulador explícito em memória do cliente remoto para desenvolvimento local e
/// testes unitários. Nunca compilado em binários de produção.
pub struct LocalDevSimulatorClient {
    state: Mutex<SimulatorState>,
    available: AtomicBool,
    signing_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
    witness_keys: Vec<(String, SigningKey)>,
    pinned_trust: PinnedEnclaveTrust,
}

impl LocalDevSimulatorClient {
    pub fn new() -> Self {
        let (pk, sk) = generate_ml_dsa_65_keypair().expect("simulated ML-DSA-65 keygen");
        let pk_bytes = pk.to_bytes();
        let pk_hex = hex::encode(pk_bytes);

        let attestation_root_sk = SigningKey::from_bytes(&[0xA1; 32]);
        let attestation_root_pk_hex = hex::encode(attestation_root_sk.verifying_key().to_bytes());
        let measurement_hex = hex::encode([0x42u8; 48]);
        let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));
        let att_msg = TeeAttestationEvidence::signing_bytes(
            TeePlatform::Simulated,
            &measurement_hex,
            &report_data_hex,
        );
        let att_sig = attestation_root_sk.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::Simulated,
            enclave_measurement_hex: measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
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
            expected_platform: TeePlatform::Simulated,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: attestation_root_pk_hex,
            pinned_public_key_hex: pk_hex,
            trusted_witnesses,
            witness_quorum_threshold: 2,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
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

    /// Simula indisponibilidade de rede/enclave para testes de falha fechada.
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
    fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidentialError> {
        self.ensure_available()?;
        let mut state = self.state.lock().unwrap();
        let index = state.records.len() as u64;
        let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        state.next_timestamp += 1;
        let timestamp = state.next_timestamp;
        let record = EvidentialRecord::build(index, payload.clone(), timestamp, prev_hash);
        let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());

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
            .sign(&msg, ML_DSA_65_CTX)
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
        state.latest_checkpoint = Some(checkpoint.clone());

        let raw = EvidentialReceipt {
            mmr_profile: PROFILE_ID.to_string(),
            leaf_digest_hex: hex::encode(leaf_digest),
            record,
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            inclusion_proof,
            checkpoint,
        };
        VerifiedReceipt::verify(raw, &payload, &self.pinned_trust).map_err(Into::into)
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
