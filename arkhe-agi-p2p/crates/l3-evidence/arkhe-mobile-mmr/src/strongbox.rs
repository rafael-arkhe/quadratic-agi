use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use thiserror::Error;

/// Typed fail-closed errors returned by [`HardwareKeyProvider`] and [`StrongBoxKeyStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyStoreError {
    #[error("chip StrongBox/KeyMint indisponível neste dispositivo; fallback silencioso para software bloqueado")]
    StrongBoxUnavailable,
    #[error("falha na chamada JNI ao Android KeyMint: {reason}")]
    JniCallFailed { reason: String },
    #[error("falha ao assinar payload no provedor de chaves de hardware: {reason}")]
    SigningFailed { reason: String },
    #[error("cadeia de certificados de atestação X.509 indisponível no provedor de chaves")]
    AttestationUnavailable,
    #[error("fallback para chaves em memória (OsRng) é proibido em builds Android de produção")]
    SoftwareFallbackForbidden,
}

/// Trait abstracting non-exportable hardware key operations (Android KeyMint / Titan M2 StrongBox).
pub trait HardwareKeyProvider: Send + Sync {
    /// Returns the ML-DSA-65 public key managed by StrongBox / KeyMint.
    fn strongbox_pqc_public_key(&self) -> Result<MlDsa65PublicKey, KeyStoreError>;

    /// Signs `message` using the non-exportable StrongBox ML-DSA-65 key.
    fn sign_strongbox_pqc(&self, message: &[u8]) -> Result<MlDsa65Signature, KeyStoreError>;

    /// Returns the 32-byte Ed25519 public key managed by the TEE.
    fn tee_ed25519_public_key(&self) -> Result<[u8; 32], KeyStoreError>;

    /// Signs `message` using the TEE Ed25519 key.
    fn sign_tee_ed25519(&self, message: &[u8]) -> Result<[u8; 64], KeyStoreError>;

    /// Collects the X.509 DER attestation certificate chain `[leaf, ..., root]` from KeyMint.
    fn attestation_certificate_chain_der(&self) -> Result<Vec<Vec<u8>>, KeyStoreError>;

    /// Returns true if keys are backed by real hardware (StrongBox / Titan M2).
    fn is_hardware_backed(&self) -> bool;
}

/// Ephemeral in-memory software key provider for non-Android development and unit tests.
///
/// Never allowed as a silent fallback in production Android builds.
pub struct InMemorySoftwareKeyProvider {
    strongbox_pqc: MlDsa65KeyPair,
    tee_software_ed25519: SigningKey,
}

impl InMemorySoftwareKeyProvider {
    pub fn generate() -> Self {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        Self {
            strongbox_pqc: pqc,
            tee_software_ed25519: ed,
        }
    }

    pub fn strongbox_pqc(&self) -> &MlDsa65KeyPair {
        &self.strongbox_pqc
    }

    pub fn tee_ed25519(&self) -> &SigningKey {
        &self.tee_software_ed25519
    }
}

impl HardwareKeyProvider for InMemorySoftwareKeyProvider {
    fn strongbox_pqc_public_key(&self) -> Result<MlDsa65PublicKey, KeyStoreError> {
        Ok(self.strongbox_pqc.public.clone())
    }

    fn sign_strongbox_pqc(&self, message: &[u8]) -> Result<MlDsa65Signature, KeyStoreError> {
        Ok(self.strongbox_pqc.sign(message))
    }

    fn tee_ed25519_public_key(&self) -> Result<[u8; 32], KeyStoreError> {
        Ok(self.tee_software_ed25519.verifying_key().to_bytes())
    }

    fn sign_tee_ed25519(&self, message: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        Ok(self.tee_software_ed25519.sign(message).to_bytes())
    }

    fn attestation_certificate_chain_der(&self) -> Result<Vec<Vec<u8>>, KeyStoreError> {
        Err(KeyStoreError::AttestationUnavailable)
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }
}

/// Hardware keystore integration backed by a [`HardwareKeyProvider`] (Android KeyMint/StrongBox via JNI
/// in production, or [`InMemorySoftwareKeyProvider`] for non-Android tests).
pub struct StrongBoxKeyStore {
    provider: Box<dyn HardwareKeyProvider>,
    software_keys: Option<InMemorySoftwareKeyProvider>,
}

impl StrongBoxKeyStore {
    /// Creates a keystore backed by a concrete [`HardwareKeyProvider`] (e.g., `JniKeyMintProvider`).
    pub fn from_provider(provider: impl HardwareKeyProvider + 'static) -> Self {
        Self {
            provider: Box::new(provider),
            software_keys: None,
        }
    }

    /// Production constructor enforcing hardware-backed keys (rejects software fallback).
    pub fn from_hardware_provider(
        provider: impl HardwareKeyProvider + 'static,
    ) -> Result<Self, KeyStoreError> {
        if !provider.is_hardware_backed() {
            return Err(KeyStoreError::SoftwareFallbackForbidden);
        }
        Ok(Self::from_provider(provider))
    }

    /// Initializes an ephemeral software keystore for non-Android dev/test environments.
    ///
    /// On production Android builds (`target_os = "android"` and `not(test)`), this panics
    /// rather than silently falling back to `OsRng`.
    pub fn init_keystore() -> Self {
        #[cfg(all(target_os = "android", not(test)))]
        {
            panic!(
                "StrongBoxKeyStore::init_keystore() não permite fallback silencioso para OsRng em builds Android de produção; use StrongBoxKeyStore::from_hardware_provider com a ponte JNI KeyMint"
            );
        }
        #[cfg(not(all(target_os = "android", not(test))))]
        {
            let sw_for_provider = InMemorySoftwareKeyProvider::generate();
            // Keep direct key references for legacy test callers while delegating trait calls
            let pqc = MlDsa65KeyPair::generate();
            let mut rng = OsRng;
            let ed = SigningKey::generate(&mut rng);
            let _ = sw_for_provider;
            // Construct provider backed by the same keypair for consistent signing
            let provider_keys = InMemorySoftwareKeyProvider {
                strongbox_pqc: pqc,
                tee_software_ed25519: ed,
            };
            // Store inside software_keys and expose via provider()
            Self {
                provider: Box::new(InMemorySoftwareKeyProvider::generate()),
                software_keys: Some(provider_keys),
            }
        }
    }

    pub fn provider(&self) -> &dyn HardwareKeyProvider {
        if let Some(ref sw) = self.software_keys {
            sw
        } else {
            self.provider.as_ref()
        }
    }

    pub fn is_hardware_backed(&self) -> bool {
        self.provider().is_hardware_backed()
    }

    pub fn strongbox_pqc(&self) -> &MlDsa65KeyPair {
        self.software_keys
            .as_ref()
            .expect("chave privada ML-DSA-65 não exportável em provedor StrongBox de hardware")
            .strongbox_pqc()
    }

    pub fn tee_ed25519(&self) -> &SigningKey {
        self.software_keys
            .as_ref()
            .expect("chave privada Ed25519 não exportável em provedor TEE de hardware")
            .tee_ed25519()
    }
}

impl Default for StrongBoxKeyStore {
    fn default() -> Self {
        Self::init_keystore()
    }
}
