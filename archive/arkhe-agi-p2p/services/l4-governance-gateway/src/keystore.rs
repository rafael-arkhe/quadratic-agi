use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustRoot, MlDsa65KeyPair, RsiAdmissionCertificate};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

/// Abstraction over hardware-backed keystores (HSM/StrongBox/KMS) or isolated secret managers.
///
/// Gateway signing keys must never be loaded from plaintext configuration files.
pub trait GatewayKeyProvider: Send + Sync {
    fn gateway_id(&self) -> &str;
    fn trust_root(&self) -> GatewayTrustRoot;
    fn issue_certificate(
        &self,
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        issued_at: u64,
    ) -> Result<RsiAdmissionCertificate, CryptoError>;
}

/// Isolated in-memory keystore holding zeroizing ML-DSA-65 and Ed25519 signing keys.
///
/// In production, replace with a hardware KMS/HSM provider implementing [`GatewayKeyProvider`].
pub struct IsolatedGatewayKeystore {
    gateway_id: String,
    pqc_key: MlDsa65KeyPair,
    ed_key: SigningKey,
}

impl IsolatedGatewayKeystore {
    /// Generates a fresh ephemeral hybrid keypair from the OS CSPRNG.
    pub fn generate(gateway_id: impl Into<String>) -> Self {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        Self {
            gateway_id: gateway_id.into(),
            pqc_key,
            ed_key,
        }
    }

    /// Constructs a keystore from already-isolated key material retrieved from a secret manager.
    pub fn from_isolated_keys(
        gateway_id: impl Into<String>,
        pqc_key: MlDsa65KeyPair,
        ed_key: SigningKey,
    ) -> Self {
        Self {
            gateway_id: gateway_id.into(),
            pqc_key,
            ed_key,
        }
    }
}

impl GatewayKeyProvider for IsolatedGatewayKeystore {
    fn gateway_id(&self) -> &str {
        &self.gateway_id
    }

    fn trust_root(&self) -> GatewayTrustRoot {
        GatewayTrustRoot {
            gateway_id: self.gateway_id.clone(),
            pqc_pubkey: self.pqc_key.public.clone(),
            ed25519_pubkey: self.ed_key.verifying_key().to_bytes(),
        }
    }

    fn issue_certificate(
        &self,
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        issued_at: u64,
    ) -> Result<RsiAdmissionCertificate, CryptoError> {
        RsiAdmissionCertificate::issue(
            proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            issued_at,
            self.gateway_id.clone(),
            &self.pqc_key,
            &self.ed_key,
        )
    }
}
