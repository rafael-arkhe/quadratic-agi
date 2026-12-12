use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
pub use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use subtle::ConstantTimeEq;

/// Domain separation tag for L4 Governance Gateway RSI admission certificates.
pub const RSI_ADMISSION_CERT_DOMAIN: &str = "ARKHE:L4_GATEWAY:RSI_ADMISSION_CERTIFICATE:v1";

/// Byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Signs `message` with an Ed25519 signing key and returns the 64-byte signature.
pub fn sign_ed25519(signing_key: &SigningKey, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
    signing_key.sign(message).to_bytes()
}

/// Verifies an Ed25519 signature strictly (`verify_strict`) against `public_key`.
pub fn verify_ed25519_strict(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|e| CryptoError::Ed25519(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|e| CryptoError::Ed25519(e.to_string()))
}

/// Verifies an Ed25519 signature strictly against a non-empty list of pinned trust roots.
pub fn verify_ed25519_against(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
    trusted_keys: &[[u8; ED25519_PUBLIC_KEY_LEN]],
) -> Result<(), CryptoError> {
    if trusted_keys.is_empty() || !trusted_keys.contains(public_key) {
        return Err(CryptoError::UntrustedKey);
    }
    verify_ed25519_strict(public_key, message, signature)
}

/// Byte length of a FIPS 204 ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Byte length of a FIPS 204 ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Empty domain-separation context for FIPS 204 ML-DSA-65 signing/verification.
const ML_DSA_CONTEXT: &[u8] = &[];

/// ML-DSA-65 (FIPS 204) post-quantum digital signature (3309 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65Signature {
    pub sig_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) post-quantum public key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65PublicKey {
    pub key_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) keypair.
///
/// Retains `fips204::ml_dsa_65::PrivateKey`, which derives `ZeroizeOnDrop` so
/// secret key material is automatically scrubbed when dropped.
pub struct MlDsa65KeyPair {
    pub public: MlDsa65PublicKey,
    private: ml_dsa_65::PrivateKey,
}

impl MlDsa65KeyPair {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("FIPS 204 ML-DSA-65 key generation failed");

        Self {
            public: MlDsa65PublicKey {
                key_bytes: pk.into_bytes().to_vec(),
            },
            private: sk,
        }
    }

    pub fn sign(&self, message: &[u8]) -> MlDsa65Signature {
        let sig = self
            .private
            .try_sign(message, ML_DSA_CONTEXT)
            .expect("FIPS 204 ML-DSA-65 signing failed");
        MlDsa65Signature {
            sig_bytes: sig.to_vec(),
        }
    }
}

impl MlDsa65PublicKey {
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        let Ok(pk_bytes): Result<[u8; ml_dsa_65::PK_LEN], _> = self.key_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(sig_bytes): Result<[u8; ml_dsa_65::SIG_LEN], _> =
            signature.sig_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
            return false;
        };

        pk.verify(message, &sig_bytes, ML_DSA_CONTEXT)
    }
}

/// Distributed Hybrid Checkpoint Signature
/// StrongBox enforces ML-DSA-65; TEE/software enforces Ed25519
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedHybridSignature {
    pub strongbox_pqc_sig: MlDsa65Signature,
    pub strongbox_pqc_pubkey: MlDsa65PublicKey,
    pub tee_ed25519_sig: Vec<u8>,
    pub tee_ed25519_pubkey: Vec<u8>,
}

impl DistributedHybridSignature {
    pub fn sign(pqc_key: &MlDsa65KeyPair, ed_key: &SigningKey, message: &[u8]) -> Self {
        let pqc_sig = pqc_key.sign(message);
        let ed_sig = ed_key.sign(message);

        Self {
            strongbox_pqc_sig: pqc_sig,
            strongbox_pqc_pubkey: pqc_key.public.clone(),
            tee_ed25519_sig: ed_sig.to_bytes().to_vec(),
            tee_ed25519_pubkey: ed_key.verifying_key().to_bytes().to_vec(),
        }
    }

    /// Verifies both signatures strictly against expected pinned public keys.
    /// Rejects any mismatch against the embedded keys and verifies both signatures
    /// directly using the caller-supplied expected keys.
    pub fn verify(
        &self,
        message: &[u8],
        expected_pqc_pubkey: &MlDsa65PublicKey,
        expected_ed25519_pubkey: &[u8; 32],
    ) -> Result<(), CryptoError> {
        if self.strongbox_pqc_pubkey.key_bytes.len() != expected_pqc_pubkey.key_bytes.len()
            || !bool::from(
                self.strongbox_pqc_pubkey
                    .key_bytes
                    .as_slice()
                    .ct_eq(expected_pqc_pubkey.key_bytes.as_slice()),
            )
        {
            return Err(CryptoError::UntrustedKey);
        }

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }

        if !bool::from(
            self.tee_ed25519_pubkey
                .as_slice()
                .ct_eq(expected_ed25519_pubkey.as_slice()),
        ) {
            return Err(CryptoError::UntrustedKey);
        }

        // 1. Verify StrongBox ML-DSA-65 signature (FIPS 204) with the pinned key
        if !expected_pqc_pubkey.verify(message, &self.strongbox_pqc_sig) {
            return Err(CryptoError::InvalidPqcSignature);
        }

        // 2. Verify TEE Ed25519 signature strictly with the pinned key
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.tee_ed25519_sig);
        verify_ed25519_strict(expected_ed25519_pubkey, message, &sig_bytes)
    }

    /// Verifies both signatures strictly against externally pinned trust roots.
    pub fn verify_against(
        &self,
        message: &[u8],
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        if trusted_pqc_keys.is_empty() || trusted_ed25519_keys.is_empty() {
            return Err(CryptoError::UntrustedKey);
        }

        let Some(pinned_pqc) = trusted_pqc_keys
            .iter()
            .find(|k| *k == &self.strongbox_pqc_pubkey)
        else {
            return Err(CryptoError::UntrustedKey);
        };

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&self.tee_ed25519_pubkey);
        let Some(pinned_ed) = trusted_ed25519_keys.iter().find(|k| *k == &pk_bytes) else {
            return Err(CryptoError::UntrustedKey);
        };

        self.verify(message, pinned_pqc, pinned_ed)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("Assinatura PQC ML-DSA-65 inválida")]
    InvalidPqcSignature,
    #[error("Comprimento de chave ou assinatura Ed25519 inválido")]
    InvalidEd25519KeyLength,
    #[error("Erro Ed25519: {0}")]
    Ed25519(String),
    #[error("A chave pública incorporada não está presente na raiz confiável")]
    UntrustedKey,
    #[error("Erro de serialização canônica do certificado: {0}")]
    SerializationError(String),
    #[error("Quórum de gateways insuficiente: exigido {required}, verificado {verified}")]
    InsufficientGatewayQuorum { required: usize, verified: usize },
    #[error("Política de confiança do gateway inválida ou não configurada")]
    InvalidGatewayPolicy,
    #[error("Divergência de vínculo no certificado de admissão RSI: {0}")]
    CertificateBindingMismatch(&'static str),
}

/// Pinned cryptographic identity of a trusted L4 Governance Gateway instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTrustRoot {
    pub gateway_id: String,
    pub pqc_pubkey: MlDsa65PublicKey,
    pub ed25519_pubkey: [u8; 32],
}

/// Fail-closed gateway trust policy supporting single-gateway or k-of-n threshold quorums.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTrustPolicy {
    pub trusted_gateways: Vec<GatewayTrustRoot>,
    pub required_quorum: usize,
}

impl GatewayTrustPolicy {
    /// Creates a policy requiring a single pinned gateway.
    pub fn single(root: GatewayTrustRoot) -> Self {
        Self {
            trusted_gateways: vec![root],
            required_quorum: 1,
        }
    }

    /// Creates a fail-closed threshold quorum policy across distinct trusted gateways.
    pub fn quorum(
        trusted_gateways: Vec<GatewayTrustRoot>,
        required_quorum: usize,
    ) -> Result<Self, CryptoError> {
        if trusted_gateways.is_empty()
            || required_quorum == 0
            || required_quorum > trusted_gateways.len()
        {
            return Err(CryptoError::InvalidGatewayPolicy);
        }
        Ok(Self {
            trusted_gateways,
            required_quorum,
        })
    }

    /// Verifies that `certs` contain at least `required_quorum` valid certificates from distinct
    /// pinned gateways binding the exact `(proposal_id, final_accumulator_hash, delta_bundle_digest)`.
    pub fn verify_certificates(
        &self,
        certs: &[RsiAdmissionCertificate],
        expected_proposal_id: &Digest32,
        expected_final_accumulator_hash: &Digest32,
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<(), CryptoError> {
        if self.trusted_gateways.is_empty()
            || self.required_quorum == 0
            || self.required_quorum > self.trusted_gateways.len()
        {
            return Err(CryptoError::InvalidGatewayPolicy);
        }

        let mut verified_gateways = HashSet::new();
        for cert in certs {
            if cert.proposal_id != *expected_proposal_id {
                return Err(CryptoError::CertificateBindingMismatch("proposal_id"));
            }
            if cert.final_accumulator_hash != *expected_final_accumulator_hash {
                return Err(CryptoError::CertificateBindingMismatch(
                    "final_accumulator_hash",
                ));
            }
            if cert.delta_bundle_digest != *expected_delta_bundle_digest {
                return Err(CryptoError::CertificateBindingMismatch(
                    "delta_bundle_digest",
                ));
            }

            let Some(root) = self
                .trusted_gateways
                .iter()
                .find(|g| g.gateway_id == cert.gateway_id)
            else {
                return Err(CryptoError::UntrustedKey);
            };

            cert.verify_with_root(root)?;
            verified_gateways.insert(root.gateway_id.clone());
        }

        if verified_gateways.len() < self.required_quorum {
            return Err(CryptoError::InsufficientGatewayQuorum {
                required: self.required_quorum,
                verified: verified_gateways.len(),
            });
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct RsiAdmissionCertSigningPayload<'a> {
    proposal_id: &'a Digest32,
    final_accumulator_hash: &'a Digest32,
    delta_bundle_digest: &'a Digest32,
    nostr_event_id: &'a Digest32,
    issued_at: u64,
    gateway_id: &'a str,
}

/// Domain-separated hybrid-signed admission certificate issued by the L4 Governance Gateway.
///
/// Binds `proposal_id`, `final_accumulator_hash`, and `delta_bundle_digest` so P2P nodes
/// (`hyperspace-node`, `omninode`) can verify RSI safety in constant time without Nostr or secp256k1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiAdmissionCertificate {
    pub proposal_id: Digest32,
    pub final_accumulator_hash: Digest32,
    pub delta_bundle_digest: Digest32,
    pub nostr_event_id: Digest32,
    pub issued_at: u64,
    pub gateway_id: String,
    pub signature: DistributedHybridSignature,
}

impl RsiAdmissionCertificate {
    /// Computes the domain-separated canonical CBOR digest covered by `signature`.
    pub fn signing_digest(&self) -> Result<Digest32, CryptoError> {
        let payload = RsiAdmissionCertSigningPayload {
            proposal_id: &self.proposal_id,
            final_accumulator_hash: &self.final_accumulator_hash,
            delta_bundle_digest: &self.delta_bundle_digest,
            nostr_event_id: &self.nostr_event_id,
            issued_at: self.issued_at,
            gateway_id: &self.gateway_id,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(RSI_ADMISSION_CERT_DOMAIN, &encoded))
    }

    /// Issues and signs a new admission certificate using the gateway's hybrid keys.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        issued_at: u64,
        gateway_id: String,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<Self, CryptoError> {
        let payload = RsiAdmissionCertSigningPayload {
            proposal_id: &proposal_id,
            final_accumulator_hash: &final_accumulator_hash,
            delta_bundle_digest: &delta_bundle_digest,
            nostr_event_id: &nostr_event_id,
            issued_at,
            gateway_id: &gateway_id,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        let digest = arkhe_core::hash_domain(RSI_ADMISSION_CERT_DOMAIN, &encoded);
        let signature = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(Self {
            proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            issued_at,
            gateway_id,
            signature,
        })
    }

    /// Verifies this certificate strictly against a single pinned `GatewayTrustRoot`.
    pub fn verify_with_root(&self, root: &GatewayTrustRoot) -> Result<(), CryptoError> {
        if self.gateway_id != root.gateway_id {
            return Err(CryptoError::UntrustedKey);
        }
        let digest = self.signing_digest()?;
        self.signature
            .verify(digest.as_bytes(), &root.pqc_pubkey, &root.ed25519_pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_mldsa65_flow_and_lengths() {
        let keypair = MlDsa65KeyPair::generate();
        assert_eq!(keypair.public.key_bytes.len(), ml_dsa_65::PK_LEN);
        assert_eq!(keypair.public.key_bytes.len(), 1952);

        let msg = b"arkhe inference receipt";
        let sig = keypair.sign(msg);
        assert_eq!(sig.sig_bytes.len(), ml_dsa_65::SIG_LEN);
        assert_eq!(sig.sig_bytes.len(), 3309);

        assert!(keypair.public.verify(msg, &sig));
        assert!(!keypair.public.verify(b"different msg", &sig));
    }

    #[test]
    fn test_mldsa65_rejects_public_key_only_forgery() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"forged arkhe receipt";

        // Attempt 1: legacy mock signature format using only public key + message digest
        let msg_digest = arkhe_core::hash_blake3(msg);
        let mut legacy_forged = Vec::new();
        legacy_forged.extend_from_slice(b"ML-DSA-65:");
        legacy_forged.extend_from_slice(&[0xAB; 32]);
        legacy_forged.extend_from_slice(msg_digest.as_bytes());
        legacy_forged.extend_from_slice(&keypair.public.key_bytes);
        let legacy_sig = MlDsa65Signature {
            sig_bytes: legacy_forged,
        };
        assert!(!keypair.public.verify(msg, &legacy_sig));

        // Attempt 2: exact 3309-byte forged signature constructed without private key
        let mut exact_len_forged = vec![0u8; ml_dsa_65::SIG_LEN];
        exact_len_forged[..10].copy_from_slice(b"ML-DSA-65:");
        exact_len_forged[42..74].copy_from_slice(msg_digest.as_bytes());
        exact_len_forged[74..74 + ml_dsa_65::PK_LEN].copy_from_slice(&keypair.public.key_bytes);
        let exact_len_sig = MlDsa65Signature {
            sig_bytes: exact_len_forged,
        };
        assert!(!keypair.public.verify(msg, &exact_len_sig));
    }

    #[test]
    fn test_mldsa65_rejects_tampered_signature_and_wrong_key() {
        let keypair = MlDsa65KeyPair::generate();
        let other_keypair = MlDsa65KeyPair::generate();
        let msg = b"authentic arkhe message";
        let sig = keypair.sign(msg);

        // Wrong public key
        assert!(!other_keypair.public.verify(msg, &sig));

        // Tampered signature byte
        let mut tampered = sig.clone();
        tampered.sig_bytes[0] ^= 0xFF;
        assert!(!keypair.public.verify(msg, &tampered));
    }

    #[test]
    fn test_mldsa65_rejects_invalid_lengths() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"length check message";
        let sig = keypair.sign(msg);

        // Short and long signatures
        let short_sig = MlDsa65Signature {
            sig_bytes: sig.sig_bytes[..ml_dsa_65::SIG_LEN - 1].to_vec(),
        };
        assert!(!keypair.public.verify(msg, &short_sig));

        let mut long_bytes = sig.sig_bytes.clone();
        long_bytes.push(0x00);
        let long_sig = MlDsa65Signature {
            sig_bytes: long_bytes,
        };
        assert!(!keypair.public.verify(msg, &long_sig));

        // Short (legacy 32-byte) and long public keys
        let short_pk = MlDsa65PublicKey {
            key_bytes: vec![0x11; 32],
        };
        assert!(!short_pk.verify(msg, &sig));

        let mut long_pk_bytes = keypair.public.key_bytes.clone();
        long_pk_bytes.push(0x00);
        let long_pk = MlDsa65PublicKey {
            key_bytes: long_pk_bytes,
        };
        assert!(!long_pk.verify(msg, &sig));
    }

    #[test]
    fn test_distributed_hybrid_sig() {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:merkle-mountain-range-peak-hash";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        let trusted_pqc = [pqc_key.public.clone()];
        let trusted_ed = [ed_key.verifying_key().to_bytes()];
        assert!(hybrid
            .verify_against(msg, &trusted_pqc, &trusted_ed)
            .is_ok());
        assert!(hybrid
            .verify_against(b"corrupted", &trusted_pqc, &trusted_ed)
            .is_err());

        let mut tampered_pqc = hybrid.clone();
        tampered_pqc.strongbox_pqc_sig.sig_bytes[0] ^= 0xFF;
        assert!(tampered_pqc
            .verify_against(msg, &trusted_pqc, &trusted_ed)
            .is_err());
    }

    #[test]
    fn test_distributed_hybrid_sig_rejects_mismatched_or_untrusted_keys() {
        let pqc_key = MlDsa65KeyPair::generate();
        let other_pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let other_ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:key-pinning-test";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        let expected_ed = ed_key.verifying_key().to_bytes();
        let other_ed = other_ed_key.verifying_key().to_bytes();

        // Exact pinned keys succeed
        assert!(hybrid.verify(msg, &pqc_key.public, &expected_ed).is_ok());

        // Mismatched PQC key fails with UntrustedKey
        assert!(matches!(
            hybrid.verify(msg, &other_pqc_key.public, &expected_ed),
            Err(CryptoError::UntrustedKey)
        ));

        // Mismatched Ed25519 key fails with UntrustedKey
        assert!(matches!(
            hybrid.verify(msg, &pqc_key.public, &other_ed),
            Err(CryptoError::UntrustedKey)
        ));

        // Empty trusted key lists fail closed with UntrustedKey
        assert!(matches!(
            hybrid.verify_against(msg, &[], &[expected_ed]),
            Err(CryptoError::UntrustedKey)
        ));
        assert!(matches!(
            hybrid.verify_against(msg, std::slice::from_ref(&pqc_key.public), &[]),
            Err(CryptoError::UntrustedKey)
        ));

        // Self-signed signature from untrusted attacker keys fails closed
        let attacker_hybrid = DistributedHybridSignature::sign(&other_pqc_key, &other_ed_key, msg);
        assert!(matches!(
            attacker_hybrid.verify(msg, &pqc_key.public, &expected_ed),
            Err(CryptoError::UntrustedKey)
        ));
    }

    #[test]
    fn test_ed25519_strict_helpers_and_trust_pinning() {
        let signing_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let other_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let other_pk = other_key.verifying_key().to_bytes();
        let msg = b"arkhe:ed25519:strict";

        let sig = sign_ed25519(&signing_key, msg);
        assert!(verify_ed25519_strict(&pk, msg, &sig).is_ok());
        assert!(verify_ed25519_against(&pk, msg, &sig, &[pk]).is_ok());

        // Empty trusted list fails closed
        assert!(matches!(
            verify_ed25519_against(&pk, msg, &sig, &[]),
            Err(CryptoError::UntrustedKey)
        ));

        // Untrusted key fails closed
        assert!(matches!(
            verify_ed25519_against(&pk, msg, &sig, &[other_pk]),
            Err(CryptoError::UntrustedKey)
        ));

        // Tampered message fails
        assert!(verify_ed25519_against(&pk, b"tampered", &sig, &[pk]).is_err());

        // Tampered signature fails
        let mut bad_sig = sig;
        bad_sig[0] ^= 0xFF;
        assert!(verify_ed25519_against(&pk, msg, &bad_sig, &[pk]).is_err());
    }
}
