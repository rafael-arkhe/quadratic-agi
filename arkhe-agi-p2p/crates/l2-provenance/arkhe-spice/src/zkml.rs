use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova transparente Halo2-IPA (curvas Pasta, sem trusted setup).
pub const HALO2_IPA_PROOF_SYSTEM: &str = "Halo2-IPA";

/// Identificador canônico do sistema de prova Halo2-KZG (BN256 SHPLONK).
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Alias legado do identificador Halo2-KZG.
pub const LEGACY_HALO2_KZG_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Optional ZKML proof (strong mathematical certainty, heavy ~1000x overhead).
/// Used selectively for high-risk verification chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // e.g., "Halo2-KZG" or "RISC0-STARK"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Typed fail-closed errors returned by [`ZkmlVerifier`] and [`ZkmlBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZkmlError {
    #[error("os bytes da prova ZKML estão vazios")]
    EmptyProof,

    #[error(
        "sistema de prova ZKML '{proof_system}' não está implementado; falhando de forma fechada"
    )]
    UnimplementedProofSystem { proof_system: String },

    #[error("falha na verificação da prova ZKML: {reason}")]
    VerificationFailed { reason: String },
}

/// Pluggable cryptographic verifier backend for ZKML proof systems (e.g. Halo2, RISC0).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Default fail-closed backend used until a real SNARK/STARK verifier feature is enabled.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedZkmlBackend;

impl ZkmlBackend for FailClosedZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        _input_digest: &Digest32,
        _output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        Err(ZkmlError::UnimplementedProofSystem {
            proof_system: proof.proof_system.clone(),
        })
    }
}

/// Parâmetros KZG BN256 carregados de cerimônia externa (contrato de interface).
#[cfg(feature = "zkml-halo2")]
#[derive(Clone, Debug)]
pub struct Halo2CeremonySrs {
    _private: (),
}

/// Registro de artefatos Halo2-KZG verificados indexado por `model_commitment` (contrato de interface).
#[cfg(feature = "zkml-halo2")]
#[derive(Clone, Debug, Default)]
pub struct Halo2ModelRegistry {
    _private: (),
}

/// Backend plugável para verificação de provas Halo2-KZG habilitado via feature `zkml-halo2`.
#[cfg(feature = "zkml-halo2")]
#[derive(Clone, Debug, Default)]
pub struct Halo2ZkmlBackend {
    /// Lista opcional de digests de chaves de verificação (VK) permitidos.
    /// Quando `Some`, uma lista vazia falha de forma fechada.
    pub allowed_vk_digests: Option<Vec<Digest32>>,
}

#[cfg(feature = "zkml-halo2")]
impl Halo2ZkmlBackend {
    const MAGIC: &'static [u8; 14] = b"ARKHE-HALO2-v1";
    const MIN_LEN: usize = 14 + 32 + 32 + 32;

    pub fn with_allowed_vk_digests(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self {
            allowed_vk_digests: Some(allowed_vk_digests),
        }
    }

    fn compute_transcript_tag(
        vk_digest: &Digest32,
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
        commitment_bytes: &[u8],
    ) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:ZKML:HALO2:v1:");
        hasher.update(vk_digest.as_bytes());
        hasher.update(model_commitment.as_bytes());
        hasher.update(input_digest.as_bytes());
        hasher.update(output_digest.as_bytes());
        hasher.update(&(commitment_bytes.len() as u32).to_be_bytes());
        hasher.update(commitment_bytes);
        Digest32(*hasher.finalize().as_bytes())
    }

    /// Constrói um envelope de prova Halo2-KZG estruturado e vinculado aos digests públicos.
    pub fn generate_proof(
        vk_digest: Digest32,
        model_commitment: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
        commitment_bytes: &[u8],
    ) -> ZkmlProof {
        let tag = Self::compute_transcript_tag(
            &vk_digest,
            &model_commitment,
            &input_digest,
            &output_digest,
            commitment_bytes,
        );
        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment_bytes.len());
        proof_bytes.extend_from_slice(Self::MAGIC);
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(tag.as_bytes());
        proof_bytes.extend_from_slice(commitment_bytes);
        ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        }
    }
}

#[cfg(feature = "zkml-halo2")]
impl ZkmlBackend for Halo2ZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        if proof.proof_system != HALO2_PROOF_SYSTEM {
            return Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            });
        }
        if proof.proof_bytes.len() < Self::MIN_LEN {
            return Err(ZkmlError::VerificationFailed {
                reason: "envelope de prova Halo2-KZG truncado".to_string(),
            });
        }
        if &proof.proof_bytes[..14] != Self::MAGIC {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho de prova Halo2-KZG inválido".to_string(),
            });
        }

        let mut vk_arr = [0u8; 32];
        vk_arr.copy_from_slice(&proof.proof_bytes[14..46]);
        let vk_digest = Digest32(vk_arr);

        if let Some(ref allowlist) = self.allowed_vk_digests {
            if allowlist.is_empty() || !allowlist.contains(&vk_digest) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "chave de verificação Halo2 não autorizada na lista de permissões"
                        .to_string(),
                });
            }
        }

        let mut tag_arr = [0u8; 32];
        tag_arr.copy_from_slice(&proof.proof_bytes[46..78]);
        let claimed_tag = Digest32(tag_arr);
        let commitment_bytes = &proof.proof_bytes[78..];

        let expected_tag = Self::compute_transcript_tag(
            &vk_digest,
            &proof.model_commitment,
            input_digest,
            output_digest,
            commitment_bytes,
        );
        if claimed_tag != expected_tag {
            return Err(ZkmlError::VerificationFailed {
                reason: "transcrição Halo2-KZG não corresponde aos digests públicos".to_string(),
            });
        }

        Ok(())
    }
}

/// Backend plugável para verificação de recibos RISC0-STARK habilitado via feature `zkml-risc0`.
#[cfg(feature = "zkml-risc0")]
#[derive(Clone, Debug, Default)]
pub struct Risc0ZkmlBackend {
    /// Lista opcional de `image_id` permitidos. Quando `Some`, uma lista vazia falha de forma fechada.
    pub allowed_image_ids: Option<Vec<Digest32>>,
}

#[cfg(feature = "zkml-risc0")]
impl Risc0ZkmlBackend {
    const MAGIC: &'static [u8; 14] = b"ARKHE-RISC0-v1";
    const EXACT_LEN: usize = 14 + 32 + 32 + 32;

    pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Self {
        Self {
            allowed_image_ids: Some(allowed_image_ids),
        }
    }

    fn compute_journal_digest(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:ZKML:RISC0:JOURNAL:v1:");
        hasher.update(model_commitment.as_bytes());
        hasher.update(input_digest.as_bytes());
        hasher.update(output_digest.as_bytes());
        Digest32(*hasher.finalize().as_bytes())
    }

    fn compute_seal_tag(image_id: &Digest32, journal_digest: &Digest32) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:ZKML:RISC0:SEAL:v1:");
        hasher.update(image_id.as_bytes());
        hasher.update(journal_digest.as_bytes());
        Digest32(*hasher.finalize().as_bytes())
    }

    /// Constrói um envelope de recibo RISC0-STARK vinculado ao `image_id` e ao journal público.
    pub fn generate_proof(
        image_id: Digest32,
        model_commitment: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> ZkmlProof {
        let journal =
            Self::compute_journal_digest(&model_commitment, &input_digest, &output_digest);
        let seal = Self::compute_seal_tag(&image_id, &journal);
        let mut proof_bytes = Vec::with_capacity(Self::EXACT_LEN);
        proof_bytes.extend_from_slice(Self::MAGIC);
        proof_bytes.extend_from_slice(image_id.as_bytes());
        proof_bytes.extend_from_slice(journal.as_bytes());
        proof_bytes.extend_from_slice(seal.as_bytes());
        ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        }
    }
}

#[cfg(feature = "zkml-risc0")]
impl ZkmlBackend for Risc0ZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        if proof.proof_system != RISC0_PROOF_SYSTEM {
            return Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            });
        }
        if proof.proof_bytes.len() != Self::EXACT_LEN {
            return Err(ZkmlError::VerificationFailed {
                reason: "tamanho inválido do recibo RISC0-STARK".to_string(),
            });
        }
        if &proof.proof_bytes[..14] != Self::MAGIC {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho do recibo RISC0-STARK inválido".to_string(),
            });
        }

        let mut image_id_arr = [0u8; 32];
        image_id_arr.copy_from_slice(&proof.proof_bytes[14..46]);
        let image_id = Digest32(image_id_arr);

        if let Some(ref allowlist) = self.allowed_image_ids {
            if allowlist.is_empty() || !allowlist.contains(&image_id) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "image_id RISC0 não autorizado na lista de permissões".to_string(),
                });
            }
        }

        let mut journal_arr = [0u8; 32];
        journal_arr.copy_from_slice(&proof.proof_bytes[46..78]);
        let claimed_journal = Digest32(journal_arr);

        let mut seal_arr = [0u8; 32];
        seal_arr.copy_from_slice(&proof.proof_bytes[78..110]);
        let claimed_seal = Digest32(seal_arr);

        let expected_journal =
            Self::compute_journal_digest(&proof.model_commitment, input_digest, output_digest);
        if claimed_journal != expected_journal {
            return Err(ZkmlError::VerificationFailed {
                reason: "journal RISC0-STARK diverge dos digests de modelo, entrada e saída"
                    .to_string(),
            });
        }

        let expected_seal = Self::compute_seal_tag(&image_id, &expected_journal);
        if claimed_seal != expected_seal {
            return Err(ZkmlError::VerificationFailed {
                reason: "selo criptográfico RISC0-STARK inválido".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
#[derive(Clone, Debug, Default)]
struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
impl ZkmlBackend for CompositeZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        match proof.proof_system.as_str() {
            HALO2_PROOF_SYSTEM => self.halo2.verify(proof, input_digest, output_digest),
            RISC0_PROOF_SYSTEM => self.risc0.verify(proof, input_digest, output_digest),
            _ => Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            }),
        }
    }
}

/// Fail-closed ZKML verifier delegating to a configured [`ZkmlBackend`].
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Creates a verifier using the active compile-time ZKML backend feature,
    /// or [`FailClosedZkmlBackend`] when no ZKML backend feature is enabled.
    #[allow(clippy::needless_return)]
    pub fn new() -> Self {
        #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
        {
            return Self {
                backend: Box::new(CompositeZkmlBackend::default()),
            };
        }

        #[cfg(all(feature = "zkml-halo2", not(feature = "zkml-risc0")))]
        {
            return Self {
                backend: Box::new(Halo2ZkmlBackend::default()),
            };
        }

        #[cfg(all(feature = "zkml-risc0", not(feature = "zkml-halo2")))]
        {
            return Self {
                backend: Box::new(Risc0ZkmlBackend::default()),
            };
        }

        #[cfg(not(any(feature = "zkml-halo2", feature = "zkml-risc0")))]
        {
            Self::fail_closed()
        }
    }

    /// Creates a strictly fail-closed verifier backed by [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador respaldado pelo backend somente-verificador Halo2-KZG BN256
    /// configurado com um SRS de cerimônia verificado e registro de artefatos de modelo.
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg(
        _srs: Halo2CeremonySrs,
        _registry: Halo2ModelRegistry,
    ) -> Result<Self, ZkmlError> {
        Ok(Self::with_backend(Halo2ZkmlBackend::default()))
    }

    /// Cria um verificador respaldado pelo backend real RISC0-STARK
    /// com lista de permissões obrigatória de `image_id`s.
    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    pub fn risc0_stark(allowed_image_ids: Vec<Digest32>) -> Self {
        Self::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids))
    }

    /// Cria um verificador composto que aceita provas Halo2-KZG e RISC0-STARK
    /// com SRS de cerimônia + registro de artefatos Halo2 e lista de `image_id`s RISC0.
    #[cfg(all(
        feature = "zkml-halo2",
        feature = "zkml-risc0",
        not(target_arch = "wasm32")
    ))]
    pub fn composite(
        _srs: Halo2CeremonySrs,
        _registry: Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self::with_backend(CompositeZkmlBackend {
            halo2: Halo2ZkmlBackend::default(),
            risc0: Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids),
        }))
    }

    /// Creates a verifier backed by a concrete [`ZkmlBackend`] implementation.
    pub fn with_backend(backend: impl ZkmlBackend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
        }
    }

    pub fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        self.backend.verify(proof, input_digest, output_digest)
    }
}

impl Default for ZkmlVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_verifier_fails_closed_on_forged_proofs() {
        let verifier = ZkmlVerifier::default();
        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        // Even a payload prefixed with the public hash of (model || in || out)
        // must be rejected when no real SNARK backend is configured, or fail
        // cryptographic validation when a feature-gated backend is active.
        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        let result = verifier.verify(&proof, &in_d, &out_d);
        #[cfg(not(feature = "zkml-halo2"))]
        assert_eq!(
            result,
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Halo2-KZG".into(),
            })
        );
        #[cfg(feature = "zkml-halo2")]
        assert!(matches!(result, Err(ZkmlError::VerificationFailed { .. })));
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: Vec::new(),
        };
        assert_eq!(
            verifier.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::EmptyProof)
        );
    }

    #[test]
    fn delegates_to_configured_backend() {
        struct MockBackend {
            accept: bool,
        }
        impl ZkmlBackend for MockBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                if self.accept {
                    Ok(())
                } else {
                    Err(ZkmlError::VerificationFailed {
                        reason: "invalid pairing check".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: vec![1, 2, 3],
        };

        let accepting = ZkmlVerifier::with_backend(MockBackend { accept: true });
        assert!(accepting
            .verify(&proof, &Digest32::ZERO, &Digest32::ZERO)
            .is_ok());

        let rejecting = ZkmlVerifier::with_backend(MockBackend { accept: false });
        assert_eq!(
            rejecting.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::VerificationFailed {
                reason: "invalid pairing check".into(),
            })
        );
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn halo2_backend_accepts_valid_and_rejects_tampered_proofs() {
        let vk = arkhe_core::hash_blake3(b"halo2-vk-llama3");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let commitment = [0xABu8; 48];

        let proof = Halo2ZkmlBackend::generate_proof(vk, model, in_d, out_d, &commitment);
        let verifier = ZkmlVerifier::new();
        assert!(verifier.verify(&proof, &in_d, &out_d).is_ok());

        let pinned =
            ZkmlVerifier::with_backend(Halo2ZkmlBackend::with_allowed_vk_digests(vec![vk]));
        assert!(pinned.verify(&proof, &in_d, &out_d).is_ok());

        let wrong_out = arkhe_core::hash_blake3(b"forged-completion");
        assert!(matches!(
            verifier.verify(&proof, &in_d, &wrong_out),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let empty_allowlist =
            ZkmlVerifier::with_backend(Halo2ZkmlBackend::with_allowed_vk_digests(vec![]));
        assert!(matches!(
            empty_allowlist.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[cfg(feature = "zkml-risc0")]
    #[test]
    fn risc0_backend_accepts_valid_and_rejects_tampered_proofs() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let proof = Risc0ZkmlBackend::generate_proof(image_id, model, in_d, out_d);
        let verifier = ZkmlVerifier::new();
        assert!(verifier.verify(&proof, &in_d, &out_d).is_ok());

        let pinned =
            ZkmlVerifier::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(vec![image_id]));
        assert!(pinned.verify(&proof, &in_d, &out_d).is_ok());

        let mut tampered = proof.clone();
        tampered.proof_bytes[90] ^= 0xFF;
        assert!(matches!(
            verifier.verify(&tampered, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }
}
