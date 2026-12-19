//! Remote witness quorum anchoring replacing local file-backed anchors.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};

use arkhe_evidence_client::{
    EvidenceClientError, PinnedEnclaveTrust, SignedCheckpoint, TrustedWitness, WitnessCosignature,
};

/// Interface to an independent external witness that verifies enclave-signed
/// checkpoints for monotonic growth / non-equivocation and issues a co-signature.
pub trait RemoteWitness: Send + Sync {
    fn witness_id(&self) -> &str;
    fn public_key_hex(&self) -> String;
    fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError>;
}

/// Independent witness node (for integration tests and in-process witness
/// simulation) that enforces monotonic `tree_size`, rejects equivocation, and
/// signs valid checkpoints with its own Ed25519 key.
pub struct InMemoryWitness {
    witness_id: String,
    signing_key: SigningKey,
    online: AtomicBool,
    last_seen: Mutex<Option<(u64, String)>>,
}

impl InMemoryWitness {
    pub fn new(witness_id: impl Into<String>, secret_seed: [u8; 32]) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing_key: SigningKey::from_bytes(&secret_seed),
            online: AtomicBool::new(true),
            last_seen: Mutex::new(None),
        }
    }

    pub fn trusted_descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_key_hex(),
        }
    }

    /// Toggles witness availability to test quorum resilience and fail-closed behavior.
    pub fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }

    /// Retorna o último par `(tree_size, mmr_root_hex)` observado por esta testemunha.
    pub fn last_seen(&self) -> Option<(u64, String)> {
        self.last_seen.lock().unwrap().clone()
    }
}

impl RemoteWitness for InMemoryWitness {
    fn witness_id(&self) -> &str {
        &self.witness_id
    }

    fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(EvidenceClientError::Unavailable(format!(
                "witness `{}` is offline",
                self.witness_id
            )));
        }

        let msg = checkpoint.verify_enclave_signature_pinned(trust)?;

        let mut last = self.last_seen.lock().unwrap();
        if let Some((prev_size, ref prev_root)) = *last {
            if checkpoint.tree_size < prev_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "witness `{}` detected tree_size regression ({} < {})",
                    self.witness_id, checkpoint.tree_size, prev_size
                )));
            }
            if checkpoint.tree_size == prev_size && checkpoint.mmr_root_hex != *prev_root {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "witness `{}` detected equivocation at tree_size {}",
                    self.witness_id, checkpoint.tree_size
                )));
            }
        }
        *last = Some((checkpoint.tree_size, checkpoint.mmr_root_hex.clone()));

        let att_digest = checkpoint.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&msg, &att_digest);
        let sig = self.signing_key.sign(&witness_msg);

        Ok(WitnessCosignature {
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_key_hex(),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Remote witness quorum anchor requiring at least `quorum_threshold` distinct
/// independent witness co-signatures BEFORE any record is confirmed.
pub struct WitnessQuorumAnchor {
    witnesses: Vec<Arc<dyn RemoteWitness>>,
    quorum_threshold: usize,
    trust: PinnedEnclaveTrust,
    anchored: Mutex<Vec<SignedCheckpoint>>,
}

impl WitnessQuorumAnchor {
    pub fn new(
        witnesses: Vec<Arc<dyn RemoteWitness>>,
        quorum_threshold: usize,
        trust: PinnedEnclaveTrust,
    ) -> Result<Self, EvidenceClientError> {
        if quorum_threshold == 0 || quorum_threshold > witnesses.len() {
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                "invalid witness quorum threshold {} for {} witnesses",
                quorum_threshold,
                witnesses.len()
            )));
        }
        Ok(Self {
            witnesses,
            quorum_threshold,
            trust,
            anchored: Mutex::new(Vec::new()),
        })
    }

    /// Obtains co-signatures from the remote witness quorum and verifies the
    /// resulting checkpoint against `PinnedEnclaveTrust` before returning it.
    pub fn anchor_and_cosign(
        &self,
        mut checkpoint: SignedCheckpoint,
    ) -> Result<SignedCheckpoint, EvidenceClientError> {
        let mut cosigs = Vec::new();
        let mut seen = HashSet::new();
        let mut errors = Vec::new();

        for witness in &self.witnesses {
            match witness.cosign(&checkpoint, &self.trust) {
                Ok(cosig) => {
                    if seen.insert(cosig.witness_id.clone()) {
                        cosigs.push(cosig);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", witness.witness_id())),
            }
        }

        if cosigs.len() < self.quorum_threshold {
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                "remote witness quorum not reached ({} < {}); errors: [{}]",
                cosigs.len(),
                self.quorum_threshold,
                errors.join("; ")
            )));
        }

        checkpoint.witness_cosignatures = cosigs;
        checkpoint.verify_pinned(&self.trust)?;

        let mut guard = self.anchored.lock().unwrap();
        if let Some(prev) = guard.last() {
            if checkpoint.tree_size < prev.tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "checkpoint tree_size regressed ({} < {})",
                    checkpoint.tree_size, prev.tree_size
                )));
            }
            if checkpoint.tree_size == prev.tree_size
                && checkpoint.mmr_root_hex != prev.mmr_root_hex
            {
                return Err(EvidenceClientError::AnchorMismatch(
                    "equivocation detected".to_string(),
                ));
            }
        }
        guard.push(checkpoint.clone());
        Ok(checkpoint)
    }

    pub fn latest_checkpoint(&self) -> Option<SignedCheckpoint> {
        self.anchored.lock().unwrap().last().cloned()
    }
}
