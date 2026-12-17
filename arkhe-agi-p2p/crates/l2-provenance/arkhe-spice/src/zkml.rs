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

/// Prova ZKML opcional (certeza matemática forte, overhead elevado).
/// Utilizada seletivamente em rotas críticas de verificação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // ex.: "Halo2-IPA" ou "RISC0-STARK"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Erros tipados fail-closed retornados por [`ZkmlVerifier`] e [`ZkmlBackend`].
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

/// Backend criptográfico plugável para verificação de sistemas de prova ZKML (ex.: Halo2, RISC0).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Backend fail-closed padrão utilizado quando nenhum verificador ZKML com lista de permissões é configurado.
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

#[cfg(feature = "zkml-halo2")]
mod halo2_kzg {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;

    use arkhe_core::Digest32;
    use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
    use halo2_axiom::halo2curves::ff::PrimeField;
    use halo2_axiom::plonk::{verify_proof, Circuit, VerifyingKey};
    use halo2_axiom::poly::commitment::Params;
    use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
    use halo2_axiom::poly::kzg::multiopen::VerifierSHPLONK;
    use halo2_axiom::poly::kzg::strategy::SingleStrategy;
    use halo2_axiom::transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer};
    use halo2_axiom::SerdeFormat;
    use serde::{Deserialize, Serialize};

    use super::{ZkmlBackend, ZkmlError, ZkmlProof, HALO2_PROOF_SYSTEM};

    /// Prefixo mágico canônico v3 para envelopes de prova SNARK Halo2-KZG BN256.
    /// Envelopes legados `ARKHE-HALO2-KZG-v2` e `ARKHE-HALO2-v1` são sempre rejeitados.
    pub const HALO2_KZG_MAGIC_V3: &[u8; 18] = b"ARKHE-HALO2-KZG-v3";
    const HALO2_KZG_HEADER_LEN: usize = 18 + 32 + 4;

    /// Limite superior de `k` (domínio `2^k`) aceito na desserialização de SRS e `VerifyingKey`
    /// para evitar exaustão de memória em alvos móveis `wasm32`.
    pub const MAX_HALO2_K: u32 = 16;

    /// Tamanho máximo permitido (16 MiB) para bytes de SRS de cerimônia KZG BN256.
    pub const MAX_HALO2_SRS_BYTES: usize = 16 * 1024 * 1024;

    /// Tamanho máximo permitido (4 MiB) para bytes serializados de `VerifyingKey`.
    pub const MAX_HALO2_VK_BYTES: usize = 4 * 1024 * 1024;

    /// Tamanho máximo permitido (1 MiB) para o payload SNARK bruto de uma prova Halo2-KZG.
    pub const MAX_HALO2_PROOF_BYTES: usize = 1024 * 1024;

    /// Número máximo de colunas fixas aceitas no cabeçalho da `VerifyingKey` antes da alocação.
    const MAX_HALO2_FIXED_COLUMNS: u32 = 1024;

    /// Versão binária esperada do cabeçalho de `VerifyingKey` em `halo2-axiom 0.5.3`.
    const HALO2_VK_VERSION_BYTE: u8 = 0x02;

    /// Converte um `Digest32` de 256 bits em dois elementos de campo BN256 `Fr` de 128 bits
    /// sem perda de entropia (`2^128 < Fr::MODULUS`).
    fn digest_to_fr_pair(digest: &Digest32) -> (Fr, Fr) {
        let bytes = digest.as_bytes();
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&bytes[..16]);
        hi.copy_from_slice(&bytes[16..32]);
        (
            Fr::from_u128(u128::from_le_bytes(lo)),
            Fr::from_u128(u128::from_le_bytes(hi)),
        )
    }

    /// Deriva as 6 instâncias públicas canônicas BN256 `Fr` para
    /// `(model_commitment, input_digest, output_digest)`.
    pub fn halo2_public_instances(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> [Fr; 6] {
        let (m_lo, m_hi) = digest_to_fr_pair(model_commitment);
        let (i_lo, i_hi) = digest_to_fr_pair(input_digest);
        let (o_lo, o_hi) = digest_to_fr_pair(output_digest);
        [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]
    }

    /// Empacota os bytes brutos de uma transcrição SHPLONK produzida por um provador externo
    /// no formato canônico `ARKHE-HALO2-KZG-v3`.
    pub fn encode_halo2_kzg_v3_proof(
        model_commitment: Digest32,
        vk_digest: Digest32,
        snark_bytes: &[u8],
    ) -> Result<ZkmlProof, ZkmlError> {
        if snark_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        if snark_bytes.len() > MAX_HALO2_PROOF_BYTES {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "payload SNARK Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
                ),
            });
        }
        let snark_len =
            u32::try_from(snark_bytes.len()).map_err(|_| ZkmlError::VerificationFailed {
                reason: "tamanho da prova Halo2-KZG excede u32".to_string(),
            })?;

        let mut proof_bytes = Vec::with_capacity(HALO2_KZG_HEADER_LEN + snark_bytes.len());
        proof_bytes.extend_from_slice(HALO2_KZG_MAGIC_V3);
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(&snark_len.to_be_bytes());
        proof_bytes.extend_from_slice(snark_bytes);

        Ok(ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        })
    }

    fn reject_unchecked_format(format: SerdeFormat) -> Result<(), ZkmlError> {
        if matches!(format, SerdeFormat::RawBytesUnchecked) {
            return Err(ZkmlError::VerificationFailed {
                reason:
                    "formato RawBytesUnchecked é proibido na desserialização de artefatos Halo2-KZG"
                        .to_string(),
            });
        }
        Ok(())
    }

    fn expected_srs_byte_len(k: u32, format: SerdeFormat) -> Result<usize, ZkmlError> {
        reject_unchecked_format(format)?;
        if k == 0 || k > MAX_HALO2_K {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "parâmetro k={k} do SRS Halo2-KZG está fora do intervalo permitido (1..={MAX_HALO2_K})"
                ),
            });
        }
        let n = 1usize
            .checked_shl(k)
            .ok_or_else(|| ZkmlError::VerificationFailed {
                reason: "overflow ao calcular tamanho do domínio 2^k do SRS Halo2-KZG".to_string(),
            })?;
        let (g1_len, g2_len) = match format {
            SerdeFormat::Processed => (32usize, 64usize),
            SerdeFormat::RawBytes => (64usize, 128usize),
            SerdeFormat::RawBytesUnchecked => unreachable!(),
        };
        // layout: k (4B) + g (n * G1) + g_lagrange (n * G1) + g2 (G2) + s_g2 (G2)
        let g_total = n
            .checked_mul(2)
            .and_then(|v| v.checked_mul(g1_len))
            .ok_or_else(|| ZkmlError::VerificationFailed {
                reason: "overflow ao calcular tamanho esperado do SRS Halo2-KZG".to_string(),
            })?;
        4usize
            .checked_add(g_total)
            .and_then(|v| v.checked_add(2 * g2_len))
            .ok_or_else(|| ZkmlError::VerificationFailed {
                reason: "overflow ao calcular tamanho esperado do SRS Halo2-KZG".to_string(),
            })
    }

    /// Configuração de confiança para um modelo auditado compilado externamente em Halo2-KZG BN256.
    ///
    /// Vincula explicitamente um `model_commitment` ao `vk_digest` esperado, aos bytes
    /// serializados da `VerifyingKey`, ao parâmetro `k` do circuito e ao `srs_digest` BLAKE3
    /// do SRS de cerimônia KZG.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Halo2ModelArtifact {
        pub model_commitment: Digest32,
        pub vk_digest: Digest32,
        pub vk_bytes: Vec<u8>,
        pub circuit_k: u32,
        pub srs_digest: Digest32,
    }

    impl Halo2ModelArtifact {
        /// Calcula o digest BLAKE3 canônico dos bytes serializados de uma `VerifyingKey`.
        pub fn compute_vk_digest(vk_bytes: &[u8]) -> Digest32 {
            arkhe_core::hash_blake3(vk_bytes)
        }

        /// Calcula o digest BLAKE3 canônico dos bytes de um SRS de cerimônia KZG BN256.
        pub fn compute_srs_digest(srs_bytes: &[u8]) -> Digest32 {
            arkhe_core::hash_blake3(srs_bytes)
        }

        /// Valida limites de tamanho, digest BLAKE3 e cabeçalho da `VerifyingKey`
        /// antes de qualquer alocação de curva ou domínio.
        pub fn validate_metadata(&self) -> Result<(), ZkmlError> {
            if self.vk_bytes.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "bytes da VerifyingKey Halo2-KZG estão vazios".to_string(),
                });
            }
            if self.vk_bytes.len() > MAX_HALO2_VK_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "bytes da VerifyingKey Halo2-KZG excedem o limite de {MAX_HALO2_VK_BYTES} bytes"
                    ),
                });
            }
            if self.circuit_k == 0 || self.circuit_k > MAX_HALO2_K {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "parâmetro k={} do artefato Halo2-KZG está fora do intervalo permitido (1..={MAX_HALO2_K})",
                        self.circuit_k
                    ),
                });
            }
            if Self::compute_vk_digest(&self.vk_bytes) != self.vk_digest {
                return Err(ZkmlError::VerificationFailed {
                    reason: "hash BLAKE3 dos bytes da VerifyingKey diverge de vk_digest"
                        .to_string(),
                });
            }
            // Cabeçalho halo2-axiom: version(1) + k(4) + compress_selectors(1) + num_fixed_columns(4)
            if self.vk_bytes.len() < 10 {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho da VerifyingKey Halo2-KZG truncado".to_string(),
                });
            }
            if self.vk_bytes[0] != HALO2_VK_VERSION_BYTE {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "versão inválida no cabeçalho da VerifyingKey Halo2-KZG: 0x{:02x}",
                        self.vk_bytes[0]
                    ),
                });
            }
            let header_k = u32::from_le_bytes([
                self.vk_bytes[1],
                self.vk_bytes[2],
                self.vk_bytes[3],
                self.vk_bytes[4],
            ]);
            if header_k != self.circuit_k {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "parâmetro k={header_k} na VerifyingKey diverge de circuit_k={}",
                        self.circuit_k
                    ),
                });
            }
            if self.vk_bytes[5] > 1 {
                return Err(ZkmlError::VerificationFailed {
                    reason: "flag compress_selectors inválida na VerifyingKey Halo2-KZG"
                        .to_string(),
                });
            }
            let num_fixed_columns = u32::from_le_bytes([
                self.vk_bytes[6],
                self.vk_bytes[7],
                self.vk_bytes[8],
                self.vk_bytes[9],
            ]);
            if num_fixed_columns > MAX_HALO2_FIXED_COLUMNS {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "número de colunas fixas ({num_fixed_columns}) da VerifyingKey excede o limite de {MAX_HALO2_FIXED_COLUMNS}"
                    ),
                });
            }
            Ok(())
        }
    }

    /// Parâmetros KZG BN256 carregados estritamente de bytes externos de cerimônia auditada,
    /// com verificação obrigatória de hash BLAKE3 e limites estritos de tamanho.
    #[derive(Clone, Debug)]
    pub struct Halo2CeremonySrs {
        params: Arc<ParamsKZG<Bn256>>,
        srs_digest: Digest32,
    }

    impl Halo2CeremonySrs {
        /// Carrega `ParamsKZG<Bn256>` no formato `SerdeFormat::RawBytes` a partir de bytes
        /// externos de cerimônia cujo hash BLAKE3 corresponde exatamente a `expected_srs_digest`.
        pub fn from_bytes(
            srs_bytes: &[u8],
            expected_srs_digest: Digest32,
        ) -> Result<Self, ZkmlError> {
            Self::from_bytes_with_format(srs_bytes, expected_srs_digest, SerdeFormat::RawBytes)
        }

        /// Carrega `ParamsKZG<Bn256>` com formato explícito (`RawBytes` ou `Processed`),
        /// validando limites de tamanho, digest BLAKE3, parâmetro `k` e comprimento exato
        /// antes de desserializar pontos de curva BN256.
        pub fn from_bytes_with_format(
            srs_bytes: &[u8],
            expected_srs_digest: Digest32,
            format: SerdeFormat,
        ) -> Result<Self, ZkmlError> {
            reject_unchecked_format(format)?;
            if srs_bytes.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "bytes do SRS de cerimônia Halo2-KZG estão vazios; falhando de forma fechada"
                        .to_string(),
                });
            }
            if srs_bytes.len() > MAX_HALO2_SRS_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "SRS de cerimônia Halo2-KZG excede o limite máximo de {MAX_HALO2_SRS_BYTES} bytes"
                    ),
                });
            }
            let actual_digest = Halo2ModelArtifact::compute_srs_digest(srs_bytes);
            if actual_digest != expected_srs_digest {
                return Err(ZkmlError::VerificationFailed {
                    reason:
                        "hash BLAKE3 do SRS de cerimônia Halo2-KZG diverge do srs_digest fixado"
                            .to_string(),
                });
            }
            if srs_bytes.len() < 4 {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho do SRS de cerimônia Halo2-KZG truncado".to_string(),
                });
            }
            let k = u32::from_le_bytes([srs_bytes[0], srs_bytes[1], srs_bytes[2], srs_bytes[3]]);
            let expected_len = expected_srs_byte_len(k, format)?;
            if srs_bytes.len() != expected_len {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "tamanho do SRS de cerimônia Halo2-KZG ({}) diverge do esperado ({expected_len}) para k={k}",
                        srs_bytes.len()
                    ),
                });
            }

            let mut cursor = Cursor::new(srs_bytes);
            let params = ParamsKZG::<Bn256>::read_custom(&mut cursor, format).map_err(|e| {
                ZkmlError::VerificationFailed {
                    reason: format!("falha ao desserializar SRS de cerimônia Halo2-KZG: {e}"),
                }
            })?;
            if cursor.position() as usize != srs_bytes.len() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "bytes excedentes detectados no SRS de cerimônia Halo2-KZG".to_string(),
                });
            }

            Ok(Self {
                params: Arc::new(params),
                srs_digest: actual_digest,
            })
        }

        pub fn srs_digest(&self) -> Digest32 {
            self.srs_digest
        }

        pub fn k(&self) -> u32 {
            self.params.k()
        }
    }

    /// Artefato de modelo Halo2-KZG verificado contendo a `VerifyingKey<G1Affine>` já
    /// desserializada e vinculada ao seu `model_commitment`, `vk_digest`, `circuit_k` e `srs_digest`.
    #[derive(Clone, Debug)]
    pub struct Halo2VerifiedArtifact {
        model_commitment: Digest32,
        vk_digest: Digest32,
        circuit_k: u32,
        srs_digest: Digest32,
        vk: Arc<VerifyingKey<G1Affine>>,
    }

    impl Halo2VerifiedArtifact {
        /// Valida os metadados e desserializa a `VerifyingKey` de um circuito externo `C`
        /// usando `SerdeFormat::RawBytes`.
        pub fn from_artifact<C: Circuit<Fr>>(
            artifact: &Halo2ModelArtifact,
            circuit_params: C::Params,
        ) -> Result<Self, ZkmlError> {
            Self::from_artifact_with_format::<C>(artifact, SerdeFormat::RawBytes, circuit_params)
        }

        /// Valida os metadados e desserializa a `VerifyingKey` de um circuito externo `C`
        /// com formato explícito (`RawBytes` ou `Processed`).
        pub fn from_artifact_with_format<C: Circuit<Fr>>(
            artifact: &Halo2ModelArtifact,
            format: SerdeFormat,
            circuit_params: C::Params,
        ) -> Result<Self, ZkmlError> {
            reject_unchecked_format(format)?;
            artifact.validate_metadata()?;

            let mut cursor = Cursor::new(artifact.vk_bytes.as_slice());
            let vk = VerifyingKey::<G1Affine>::read::<_, C>(&mut cursor, format, circuit_params)
                .map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("falha ao desserializar VerifyingKey Halo2-KZG: {e}"),
                })?;
            if cursor.position() as usize != artifact.vk_bytes.len() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "bytes excedentes detectados na VerifyingKey Halo2-KZG".to_string(),
                });
            }
            if vk.get_domain().k() != artifact.circuit_k {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "domínio k={} da VerifyingKey diverge de circuit_k={}",
                        vk.get_domain().k(),
                        artifact.circuit_k
                    ),
                });
            }

            Ok(Self {
                model_commitment: artifact.model_commitment,
                vk_digest: artifact.vk_digest,
                circuit_k: artifact.circuit_k,
                srs_digest: artifact.srs_digest,
                vk: Arc::new(vk),
            })
        }

        pub fn model_commitment(&self) -> Digest32 {
            self.model_commitment
        }

        pub fn vk_digest(&self) -> Digest32 {
            self.vk_digest
        }

        pub fn circuit_k(&self) -> u32 {
            self.circuit_k
        }

        pub fn srs_digest(&self) -> Digest32 {
            self.srs_digest
        }
    }

    /// Registro de artefatos Halo2-KZG verificados indexado por `model_commitment`.
    ///
    /// Impede vinculações ambíguas rejeitando `model_commitment` duplicados e exige
    /// correspondência exata `(model_commitment, vk_digest)` durante a verificação.
    #[derive(Clone, Debug, Default)]
    pub struct Halo2ModelRegistry {
        by_model: HashMap<Digest32, Halo2VerifiedArtifact>,
    }

    impl Halo2ModelRegistry {
        /// Cria um registro vazio (que sempre falhará de forma fechada em [`Halo2ZkmlBackend::verify`]).
        pub fn empty() -> Self {
            Self {
                by_model: HashMap::new(),
            }
        }

        /// Cria um registro a partir de artefatos verificados, rejeitando `model_commitment` duplicados.
        pub fn new(artifacts: Vec<Halo2VerifiedArtifact>) -> Result<Self, ZkmlError> {
            let mut registry = Self::empty();
            for artifact in artifacts {
                registry.register(artifact)?;
            }
            Ok(registry)
        }

        /// Carrega e registra uma coleção homogênea de [`Halo2ModelArtifact`] para o circuito `C`.
        pub fn from_artifacts<C: Circuit<Fr>>(
            artifacts: &[Halo2ModelArtifact],
            circuit_params: C::Params,
        ) -> Result<Self, ZkmlError>
        where
            C::Params: Clone,
        {
            Self::from_artifacts_with_format::<C>(artifacts, SerdeFormat::RawBytes, circuit_params)
        }

        /// Carrega e registra uma coleção homogênea de [`Halo2ModelArtifact`] com formato explícito.
        pub fn from_artifacts_with_format<C: Circuit<Fr>>(
            artifacts: &[Halo2ModelArtifact],
            format: SerdeFormat,
            circuit_params: C::Params,
        ) -> Result<Self, ZkmlError>
        where
            C::Params: Clone,
        {
            let mut registry = Self::empty();
            for artifact in artifacts {
                let verified = Halo2VerifiedArtifact::from_artifact_with_format::<C>(
                    artifact,
                    format,
                    circuit_params.clone(),
                )?;
                registry.register(verified)?;
            }
            Ok(registry)
        }

        /// Registra um artefato verificado, rejeitando duplicação de `model_commitment`.
        pub fn register(&mut self, artifact: Halo2VerifiedArtifact) -> Result<(), ZkmlError> {
            if self.by_model.contains_key(&artifact.model_commitment) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "model_commitment duplicado no registro de artefatos Halo2-KZG"
                        .to_string(),
                });
            }
            self.by_model.insert(artifact.model_commitment, artifact);
            Ok(())
        }

        pub fn is_empty(&self) -> bool {
            self.by_model.is_empty()
        }

        pub fn len(&self) -> usize {
            self.by_model.len()
        }

        fn get_by_model(&self, model_commitment: &Digest32) -> Option<&Halo2VerifiedArtifact> {
            self.by_model.get(model_commitment)
        }

        fn values(&self) -> impl Iterator<Item = &Halo2VerifiedArtifact> {
            self.by_model.values()
        }
    }

    /// Backend criptográfico somente-verificador para provas SNARK Halo2-KZG BN256 (SHPLONK),
    /// habilitado via feature `zkml-halo2`.
    ///
    /// Nunca gera SRS em tempo de execução nem possui circuito embutido: exige um
    /// [`Halo2CeremonySrs`] carregado de cerimônia externa fixada por hash BLAKE3 e um
    /// [`Halo2ModelRegistry`] vinculando cada `model_commitment` à sua `VerifyingKey`.
    #[derive(Clone, Debug)]
    pub struct Halo2ZkmlBackend {
        srs: Halo2CeremonySrs,
        registry: Halo2ModelRegistry,
    }

    impl Halo2ZkmlBackend {
        /// Constrói um backend verificador validando que todos os artefatos registrados
        /// correspondem ao `srs_digest` e cabem no parâmetro `k` do SRS carregado.
        pub fn new(srs: Halo2CeremonySrs, registry: Halo2ModelRegistry) -> Result<Self, ZkmlError> {
            for artifact in registry.values() {
                if artifact.srs_digest != srs.srs_digest() {
                    return Err(ZkmlError::VerificationFailed {
                        reason:
                            "srs_digest do artefato Halo2-KZG diverge do SRS de cerimônia carregado"
                                .to_string(),
                    });
                }
                if artifact.circuit_k > srs.k() {
                    return Err(ZkmlError::VerificationFailed {
                        reason: format!(
                            "circuit_k={} do artefato excede k={} do SRS de cerimônia carregado",
                            artifact.circuit_k,
                            srs.k()
                        ),
                    });
                }
            }
            Ok(Self { srs, registry })
        }

        /// Atalho para carregar o SRS de cerimônia e uma lista homogênea de [`Halo2ModelArtifact`]
        /// em uma única chamada fail-closed.
        pub fn from_raw_artifacts<C: Circuit<Fr>>(
            srs_bytes: &[u8],
            expected_srs_digest: Digest32,
            artifacts: &[Halo2ModelArtifact],
            circuit_params: C::Params,
        ) -> Result<Self, ZkmlError>
        where
            C::Params: Clone,
        {
            let srs = Halo2CeremonySrs::from_bytes(srs_bytes, expected_srs_digest)?;
            let registry = Halo2ModelRegistry::from_artifacts::<C>(artifacts, circuit_params)?;
            Self::new(srs, registry)
        }

        pub fn srs_digest(&self) -> Digest32 {
            self.srs.srs_digest()
        }

        pub fn registered_models_len(&self) -> usize {
            self.registry.len()
        }
    }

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
            if self.registry.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "registro de artefatos Halo2-KZG está vazio; falhando de forma fechada"
                        .to_string(),
                });
            }
            if proof.proof_bytes.len() < HALO2_KZG_HEADER_LEN {
                return Err(ZkmlError::VerificationFailed {
                    reason: "envelope de prova Halo2-KZG truncado".to_string(),
                });
            }
            if proof.proof_bytes.len() > HALO2_KZG_HEADER_LEN + MAX_HALO2_PROOF_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "envelope de prova Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
                    ),
                });
            }
            if &proof.proof_bytes[..18] != HALO2_KZG_MAGIC_V3 {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho de prova Halo2-KZG inválido (esperado ARKHE-HALO2-KZG-v3)"
                        .to_string(),
                });
            }

            let mut vk_arr = [0u8; 32];
            vk_arr.copy_from_slice(&proof.proof_bytes[18..50]);
            let presented_vk_digest = Digest32(vk_arr);

            let artifact = self
                .registry
                .get_by_model(&proof.model_commitment)
                .ok_or_else(|| ZkmlError::VerificationFailed {
                    reason: "model_commitment da prova não está registrado no registro Halo2-KZG"
                        .to_string(),
                })?;

            if artifact.vk_digest != presented_vk_digest {
                return Err(ZkmlError::VerificationFailed {
                    reason: "vk_digest da prova não corresponde à VerifyingKey vinculada ao model_commitment"
                        .to_string(),
                });
            }
            if artifact.srs_digest != self.srs.srs_digest() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "srs_digest do artefato diverge do SRS de cerimônia carregado"
                        .to_string(),
                });
            }
            if artifact.circuit_k > self.srs.k() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "circuit_k do artefato excede o SRS de cerimônia carregado".to_string(),
                });
            }

            let mut len_arr = [0u8; 4];
            len_arr.copy_from_slice(&proof.proof_bytes[50..54]);
            let snark_len = u32::from_be_bytes(len_arr) as usize;
            let snark_bytes = &proof.proof_bytes[HALO2_KZG_HEADER_LEN..];
            if snark_bytes.len() != snark_len || snark_bytes.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "comprimento do payload SNARK Halo2-KZG inválido".to_string(),
                });
            }

            let instances =
                halo2_public_instances(&proof.model_commitment, input_digest, output_digest);
            let instance_slices: &[&[Fr]] = &[&instances];
            let strategy = SingleStrategy::new(self.srs.params.as_ref());
            let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(snark_bytes);

            verify_proof::<
                KZGCommitmentScheme<Bn256>,
                VerifierSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                SingleStrategy<'_, Bn256>,
            >(
                self.srs.params.as_ref(),
                artifact.vk.as_ref(),
                strategy,
                &[instance_slices],
                &mut transcript,
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("verificação criptográfica Halo2-KZG BN256 falhou: {e}"),
            })?;

            Ok(())
        }
    }
}

#[cfg(feature = "zkml-halo2")]
pub use halo2_kzg::{
    encode_halo2_kzg_v3_proof, halo2_public_instances, Halo2CeremonySrs, Halo2ModelArtifact,
    Halo2ModelRegistry, Halo2VerifiedArtifact, Halo2ZkmlBackend, HALO2_KZG_MAGIC_V3, MAX_HALO2_K,
    MAX_HALO2_PROOF_BYTES, MAX_HALO2_SRS_BYTES, MAX_HALO2_VK_BYTES,
};

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
mod risc0_stark {
    use arkhe_core::Digest32;
    use risc0_zkvm::{Digest as Risc0Digest, Receipt};
    use serde::{Deserialize, Serialize};

    use super::{ZkmlBackend, ZkmlError, ZkmlProof, RISC0_PROOF_SYSTEM};

    const RISC0_ENVELOPE_MAGIC: &[u8; 21] = b"ARKHE-RISC0-STARK-v2:";

    /// Estrutura pública decodificada do `Receipt::journal` de um convidado RISC0 zkVM.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Risc0ZkmlJournal {
        pub model_commitment: Digest32,
        pub input_digest: Digest32,
        pub output_digest: Digest32,
    }

    /// Envelope serializado contendo o `image_id` e o `risc0_zkvm::Receipt` real.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct Risc0ProofEnvelope {
        pub image_id: Digest32,
        pub receipt: Receipt,
    }

    /// Backend criptográfico real para verificação de recibos RISC0-STARK via `risc0-zkvm`,
    /// habilitado via feature `zkml-risc0` (compilado com `disable-dev-mode`).
    ///
    /// Exige uma lista de permissões não vazia de `image_id` e falha de forma fechada
    /// quando vazia ou quando o `image_id` não está autorizado.
    #[derive(Clone, Debug)]
    pub struct Risc0ZkmlBackend {
        /// Lista obrigatória de `image_id` permitidos.
        /// Uma lista vazia sempre falha de forma fechada.
        pub allowed_image_ids: Vec<Digest32>,
    }

    impl Risc0ZkmlBackend {
        pub fn new(allowed_image_ids: Vec<Digest32>) -> Self {
            Self { allowed_image_ids }
        }

        pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Self {
            Self::new(allowed_image_ids)
        }

        /// Empacota um `risc0_zkvm::Receipt` real no formato de envelope aceito por
        /// [`Risc0ZkmlBackend::verify`].
        pub fn encode_receipt(
            image_id: Digest32,
            model_commitment: Digest32,
            receipt: &Receipt,
        ) -> Result<ZkmlProof, ZkmlError> {
            let envelope = Risc0ProofEnvelope {
                image_id,
                receipt: receipt.clone(),
            };
            let json =
                serde_json::to_vec(&envelope).map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("falha ao serializar recibo RISC0-STARK: {e}"),
                })?;
            let mut proof_bytes = Vec::with_capacity(RISC0_ENVELOPE_MAGIC.len() + json.len());
            proof_bytes.extend_from_slice(RISC0_ENVELOPE_MAGIC);
            proof_bytes.extend_from_slice(&json);
            Ok(ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment,
                proof_bytes,
            })
        }
    }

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
            if self.allowed_image_ids.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason:
                        "lista de permissões de image_id RISC0-STARK está vazia; falhando de forma fechada"
                            .to_string(),
                });
            }
            if !proof.proof_bytes.starts_with(RISC0_ENVELOPE_MAGIC) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho do recibo RISC0-STARK inválido".to_string(),
                });
            }

            let envelope: Risc0ProofEnvelope = serde_json::from_slice(
                &proof.proof_bytes[RISC0_ENVELOPE_MAGIC.len()..],
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("falha ao desserializar envelope RISC0-STARK: {e}"),
            })?;

            if !self.allowed_image_ids.contains(&envelope.image_id) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "image_id RISC0 não autorizado na lista de permissões".to_string(),
                });
            }

            let risc0_image_id = Risc0Digest::from_bytes(*envelope.image_id.as_bytes());
            envelope
                .receipt
                .verify(risc0_image_id)
                .map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("verificação criptográfica RISC0-STARK falhou: {e}"),
                })?;

            let journal: Risc0ZkmlJournal =
                envelope
                    .receipt
                    .journal
                    .decode()
                    .map_err(|e| ZkmlError::VerificationFailed {
                        reason: format!("falha ao decodificar journal RISC0-STARK: {e}"),
                    })?;

            if journal.model_commitment != proof.model_commitment
                || journal.input_digest != *input_digest
                || journal.output_digest != *output_digest
            {
                return Err(ZkmlError::VerificationFailed {
                    reason: "journal RISC0-STARK diverge dos digests de modelo, entrada e saída"
                        .to_string(),
                });
            }

            Ok(())
        }
    }
}

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub use risc0_stark::{Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal};

/// Backend composto que roteia provas Halo2-KZG e RISC0-STARK para seus respectivos
/// verificadores criptográficos reais com listas de permissões explícitas.
#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
#[derive(Clone, Debug)]
pub struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
impl CompositeZkmlBackend {
    pub fn new(halo2: Halo2ZkmlBackend, risc0: Risc0ZkmlBackend) -> Self {
        Self { halo2, risc0 }
    }

    pub fn from_verified(
        srs: Halo2CeremonySrs,
        registry: Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            halo2: Halo2ZkmlBackend::new(srs, registry)?,
            risc0: Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids),
        })
    }
}

#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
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

/// Verificador ZKML fail-closed que delega para um [`ZkmlBackend`] explicitamente configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador estritamente fail-closed ([`FailClosedZkmlBackend`]).
    ///
    /// Nenhum backend criptográfico é habilitado sem uma lista de permissões explícita
    /// de `image_id`s ou um [`ZkmlBackend`] auditado explicitamente configurado.
    pub fn new() -> Self {
        Self::fail_closed()
    }

    /// Cria um verificador estritamente fail-closed respaldado por [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador respaldado pelo backend somente-verificador Halo2-KZG BN256
    /// configurado com um SRS de cerimônia verificado e registro de artefatos de modelo.
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg(
        srs: Halo2CeremonySrs,
        registry: Halo2ModelRegistry,
    ) -> Result<Self, ZkmlError> {
        Ok(Self::with_backend(Halo2ZkmlBackend::new(srs, registry)?))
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
        srs: Halo2CeremonySrs,
        registry: Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self::with_backend(CompositeZkmlBackend::from_verified(
            srs,
            registry,
            allowed_image_ids,
        )?))
    }

    /// Cria um verificador respaldado por uma implementação concreta de [`ZkmlBackend`].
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

        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        assert_eq!(
            verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            })
        );
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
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
                        reason: "invalid ipa check".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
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
                reason: "invalid ipa check".into(),
            })
        );
    }

    #[cfg(feature = "zkml-halo2")]
    mod halo2_test_fixture {
        use super::*;
        use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, Instance, ProvingKey, Selector,
        };
        use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
        use halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use halo2_axiom::poly::Rotation;
        use halo2_axiom::transcript::{Blake2bWrite, Challenge255, TranscriptWriterBuffer};
        use halo2_axiom::SerdeFormat;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        pub const TEST_CIRCUIT_K: u32 = 5;

        /// Parâmetros quantizados de uma camada linear `y = sum(w_i * x_i) + bias`
        /// embutidos como constantes fixas na `VerifyingKey` do modelo.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct QuantizedLinearParams {
            pub weights: [u64; 4],
            pub bias: u64,
        }

        impl Default for QuantizedLinearParams {
            fn default() -> Self {
                Self {
                    weights: [3, 5, 7, 11],
                    bias: 13,
                }
            }
        }

        #[derive(Clone, Debug)]
        pub struct QuantizedLinearConfig {
            a: Column<Advice>,
            b: Column<Advice>,
            c: Column<Advice>,
            fixed_w: Column<Fixed>,
            s_mul_add: Selector,
            s_pack: Selector,
            s_sq_bias: Selector,
            instance: Column<Instance>,
        }

        /// Circuito de teste ML real (camada linear quantizada `y = W * x + b`)
        /// com pesos congelados na coluna fixa (vinculados à `VerifyingKey`) e
        /// instâncias públicas `[m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]`.
        #[derive(Clone)]
        pub struct QuantizedLinearLayerCircuit {
            pub params: QuantizedLinearParams,
            pub inputs: [u64; 4],
        }

        impl QuantizedLinearLayerCircuit {
            pub fn new(params: QuantizedLinearParams, inputs: [u64; 4]) -> Self {
                Self { params, inputs }
            }

            pub fn compute_digests(
                params: &QuantizedLinearParams,
                inputs: &[u64; 4],
            ) -> (Digest32, Digest32, Digest32) {
                let model_lo = (params.weights[0] as u128)
                    + ((params.weights[1] as u128) << 16)
                    + ((params.weights[2] as u128) << 32)
                    + ((params.weights[3] as u128) << 48);
                let model_hi = params.bias as u128;

                let input_lo = (inputs[0] as u128)
                    + ((inputs[1] as u128) << 16)
                    + ((inputs[2] as u128) << 32)
                    + ((inputs[3] as u128) << 48);
                let input_hi = (inputs[0] as u128)
                    + (inputs[1] as u128)
                    + (inputs[2] as u128)
                    + (inputs[3] as u128);

                let y = (params.weights[0] as u128) * (inputs[0] as u128)
                    + (params.weights[1] as u128) * (inputs[1] as u128)
                    + (params.weights[2] as u128) * (inputs[2] as u128)
                    + (params.weights[3] as u128) * (inputs[3] as u128)
                    + (params.bias as u128);
                let output_lo = y;
                let output_hi = y * y + (params.bias as u128);

                (
                    u128_pair_to_digest(model_lo, model_hi),
                    u128_pair_to_digest(input_lo, input_hi),
                    u128_pair_to_digest(output_lo, output_hi),
                )
            }
        }

        fn u128_pair_to_digest(lo: u128, hi: u128) -> Digest32 {
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(&lo.to_le_bytes());
            bytes[16..].copy_from_slice(&hi.to_le_bytes());
            Digest32(bytes)
        }

        impl Circuit<Fr> for QuantizedLinearLayerCircuit {
            type Config = QuantizedLinearConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = QuantizedLinearParams;

            fn without_witnesses(&self) -> Self {
                Self {
                    params: self.params.clone(),
                    inputs: [0; 4],
                }
            }

            fn params(&self) -> Self::Params {
                self.params.clone()
            }

            fn configure_with_params(
                meta: &mut ConstraintSystem<Fr>,
                _params: Self::Params,
            ) -> Self::Config {
                let a = meta.advice_column();
                let b = meta.advice_column();
                let c = meta.advice_column();
                let fixed_w = meta.fixed_column();
                let instance = meta.instance_column();
                let s_mul_add = meta.selector();
                let s_pack = meta.selector();
                let s_sq_bias = meta.selector();

                meta.enable_equality(a);
                meta.enable_equality(b);
                meta.enable_equality(c);
                meta.enable_equality(fixed_w);
                meta.enable_equality(instance);

                // c = a * fixed_w + b
                meta.create_gate("quantized_mac", |meta| {
                    let s = meta.query_selector(s_mul_add);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let w = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a * w + b - c)]
                });

                // c = a + fixed_w * b (empacotamento ou soma linear)
                meta.create_gate("linear_combine", |meta| {
                    let s = meta.query_selector(s_pack);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let coeff = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a + coeff * b - c)]
                });

                // c = a * a + fixed_w (compromisso quadrático de saída + viés)
                meta.create_gate("output_sq_plus_bias", |meta| {
                    let s = meta.query_selector(s_sq_bias);
                    let a = meta.query_advice(a, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let bias = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a.clone() * a + bias - c)]
                });

                QuantizedLinearConfig {
                    a,
                    b,
                    c,
                    fixed_w,
                    s_mul_add,
                    s_pack,
                    s_sq_bias,
                    instance,
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                Self::configure_with_params(meta, Self::Params::default())
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), PlonkError> {
                let public_cells = layouter.assign_region(
                    || "quantized_linear_layer",
                    |mut region| {
                        let w_fr: [Fr; 4] = self.params.weights.map(Fr::from);
                        let b_fr = Fr::from(self.params.bias);
                        let x_fr: [Fr; 4] = self.inputs.map(Fr::from);
                        let shift16 = Fr::from(1u64 << 16);
                        let shift32 = Fr::from(1u64 << 32);
                        let shift48 = Fr::from(1u64 << 48);

                        // Linhas 0..3: dot product acumulado acc = sum(w_i * x_i)
                        let zero_fixed = region.assign_fixed(config.fixed_w, 15, Fr::zero());
                        let mut x_cells = Vec::with_capacity(4);

                        config.s_mul_add.enable(&mut region, 0)?;
                        let x0_c = region.assign_advice(config.a, 0, Value::known(x_fr[0]));
                        x_cells.push(x0_c);
                        let z = region.assign_advice(config.b, 0, Value::known(Fr::zero()));
                        region.constrain_equal(z.cell(), zero_fixed);
                        region.assign_fixed(config.fixed_w, 0, w_fr[0]);
                        let mut acc_val = x_fr[0] * w_fr[0];
                        let mut acc_cell = region.assign_advice(config.c, 0, Value::known(acc_val));

                        for i in 1..4 {
                            config.s_mul_add.enable(&mut region, i)?;
                            let x_c = region.assign_advice(config.a, i, Value::known(x_fr[i]));
                            x_cells.push(x_c);
                            acc_cell.copy_advice(&mut region, config.b, i);
                            region.assign_fixed(config.fixed_w, i, w_fr[i]);
                            acc_val = x_fr[i] * w_fr[i] + acc_val;
                            acc_cell = region.assign_advice(config.c, i, Value::known(acc_val));
                        }

                        // Linha 4: y = acc + 1 * bias (usando fixed_w = bias e b = 1 fixo)
                        config.s_pack.enable(&mut region, 4)?;
                        acc_cell.copy_advice(&mut region, config.a, 4);
                        let bias_fixed = region.assign_fixed(config.fixed_w, 4, b_fr);
                        let one_cell = region.assign_advice(config.b, 4, Value::known(Fr::one()));
                        let one_fixed = region.assign_fixed(config.fixed_w, 14, Fr::one());
                        region.constrain_equal(one_cell.cell(), one_fixed);
                        // Como s_pack calcula a + fixed_w * b = acc + bias * 1 = y
                        let y_val = acc_val + b_fr;
                        let o_lo_cell = region.assign_advice(config.c, 4, Value::known(y_val));

                        // Linha 5: output_hi = y * y + bias
                        config.s_sq_bias.enable(&mut region, 5)?;
                        o_lo_cell.copy_advice(&mut region, config.a, 5);
                        let bias_fixed_5 = region.assign_fixed(config.fixed_w, 5, b_fr);
                        region.constrain_equal(bias_fixed, bias_fixed_5);
                        let o_hi_val = y_val * y_val + b_fr;
                        let o_hi_cell = region.assign_advice(config.c, 5, Value::known(o_hi_val));

                        // Linhas 6..8: input_lo = x0 + 2^16*x1 + 2^32*x2 + 2^48*x3
                        config.s_pack.enable(&mut region, 6)?;
                        x_cells[0].copy_advice(&mut region, config.a, 6);
                        x_cells[1].copy_advice(&mut region, config.b, 6);
                        region.assign_fixed(config.fixed_w, 6, shift16);
                        let p1_val = x_fr[0] + shift16 * x_fr[1];
                        let p1 = region.assign_advice(config.c, 6, Value::known(p1_val));

                        config.s_pack.enable(&mut region, 7)?;
                        p1.copy_advice(&mut region, config.a, 7);
                        x_cells[2].copy_advice(&mut region, config.b, 7);
                        region.assign_fixed(config.fixed_w, 7, shift32);
                        let p2_val = p1_val + shift32 * x_fr[2];
                        let p2 = region.assign_advice(config.c, 7, Value::known(p2_val));

                        config.s_pack.enable(&mut region, 8)?;
                        p2.copy_advice(&mut region, config.a, 8);
                        x_cells[3].copy_advice(&mut region, config.b, 8);
                        region.assign_fixed(config.fixed_w, 8, shift48);
                        let i_lo_val = p2_val + shift48 * x_fr[3];
                        let i_lo_cell = region.assign_advice(config.c, 8, Value::known(i_lo_val));

                        // Linhas 9..11: input_hi = x0 + x1 + x2 + x3
                        config.s_pack.enable(&mut region, 9)?;
                        x_cells[0].copy_advice(&mut region, config.a, 9);
                        x_cells[1].copy_advice(&mut region, config.b, 9);
                        region.assign_fixed(config.fixed_w, 9, Fr::one());
                        let s1_val = x_fr[0] + x_fr[1];
                        let s1 = region.assign_advice(config.c, 9, Value::known(s1_val));

                        config.s_pack.enable(&mut region, 10)?;
                        s1.copy_advice(&mut region, config.a, 10);
                        x_cells[2].copy_advice(&mut region, config.b, 10);
                        region.assign_fixed(config.fixed_w, 10, Fr::one());
                        let s2_val = s1_val + x_fr[2];
                        let s2 = region.assign_advice(config.c, 10, Value::known(s2_val));

                        config.s_pack.enable(&mut region, 11)?;
                        s2.copy_advice(&mut region, config.a, 11);
                        x_cells[3].copy_advice(&mut region, config.b, 11);
                        region.assign_fixed(config.fixed_w, 11, Fr::one());
                        let i_hi_val = s2_val + x_fr[3];
                        let i_hi_cell = region.assign_advice(config.c, 11, Value::known(i_hi_val));

                        // Linhas 12..13: model_lo e model_hi fixados nos pesos do circuito
                        let m_lo_val =
                            w_fr[0] + shift16 * w_fr[1] + shift32 * w_fr[2] + shift48 * w_fr[3];
                        let m_lo_cell = region.assign_fixed(config.fixed_w, 12, m_lo_val);
                        let m_hi_cell = region.assign_fixed(config.fixed_w, 13, b_fr);

                        Ok([
                            m_lo_cell,
                            m_hi_cell,
                            i_lo_cell.cell(),
                            i_hi_cell.cell(),
                            o_lo_cell.cell(),
                            o_hi_cell.cell(),
                        ])
                    },
                )?;

                for (row, cell) in public_cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell, config.instance, row);
                }
                Ok(())
            }
        }

        pub struct ExternalFixture {
            pub srs_bytes: Vec<u8>,
            pub srs_digest: Digest32,
            pub params_kzg: ParamsKZG<Bn256>,
        }

        impl ExternalFixture {
            pub fn new(seed: u8) -> Self {
                let rng = StdRng::from_seed([seed; 32]);
                let params_kzg = ParamsKZG::<Bn256>::setup(TEST_CIRCUIT_K, rng);
                let mut srs_bytes = Vec::new();
                params_kzg
                    .write_custom(&mut srs_bytes, SerdeFormat::RawBytes)
                    .expect("serialização do SRS de teste");
                let srs_digest = Halo2ModelArtifact::compute_srs_digest(&srs_bytes);
                Self {
                    srs_bytes,
                    srs_digest,
                    params_kzg,
                }
            }

            pub fn compile_model(
                &self,
                model_params: QuantizedLinearParams,
            ) -> (Halo2ModelArtifact, ProvingKey<G1Affine>) {
                let empty = QuantizedLinearLayerCircuit::new(model_params.clone(), [0; 4]);
                let vk = keygen_vk(&self.params_kzg, &empty).expect("keygen_vk de teste");
                let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
                let vk_digest = Halo2ModelArtifact::compute_vk_digest(&vk_bytes);
                let (model_commitment, _, _) =
                    QuantizedLinearLayerCircuit::compute_digests(&model_params, &[0; 4]);
                let pk = keygen_pk(&self.params_kzg, vk, &empty).expect("keygen_pk de teste");
                let artifact = Halo2ModelArtifact {
                    model_commitment,
                    vk_digest,
                    vk_bytes,
                    circuit_k: TEST_CIRCUIT_K,
                    srs_digest: self.srs_digest,
                };
                (artifact, pk)
            }

            pub fn prove_v3(
                &self,
                model_params: &QuantizedLinearParams,
                artifact: &Halo2ModelArtifact,
                pk: &ProvingKey<G1Affine>,
                inputs: [u64; 4],
            ) -> (ZkmlProof, Digest32, Digest32) {
                let (model_commitment, input_digest, output_digest) =
                    QuantizedLinearLayerCircuit::compute_digests(model_params, &inputs);
                assert_eq!(model_commitment, artifact.model_commitment);

                let circuit = QuantizedLinearLayerCircuit::new(model_params.clone(), inputs);
                let instances =
                    halo2_public_instances(&model_commitment, &input_digest, &output_digest);
                let instance_slices: &[&[Fr]] = &[&instances];

                let rng = StdRng::from_seed([0x42; 32]);
                let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
                create_proof::<
                    KZGCommitmentScheme<Bn256>,
                    ProverSHPLONK<'_, Bn256>,
                    Challenge255<G1Affine>,
                    _,
                    Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                    _,
                >(
                    &self.params_kzg,
                    pk,
                    &[circuit],
                    &[instance_slices],
                    rng,
                    &mut transcript,
                )
                .expect("geração de prova SHPLONK de teste");

                let snark_bytes = transcript.finalize();
                let proof =
                    encode_halo2_kzg_v3_proof(model_commitment, artifact.vk_digest, &snark_bytes)
                        .expect("empacotamento do envelope v3");
                (proof, input_digest, output_digest)
            }
        }
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn halo2_backend_verifies_real_ml_circuit_and_rejects_forgeries_and_v2() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x11);
        let model_a = QuantizedLinearParams {
            weights: [3, 5, 7, 11],
            bias: 13,
        };
        let model_b = QuantizedLinearParams {
            weights: [2, 4, 6, 8],
            bias: 19,
        };
        let (artifact_a, pk_a) = fixture.compile_model(model_a.clone());
        let (artifact_b, pk_b) = fixture.compile_model(model_b.clone());

        let (proof_a, in_d, out_d) = fixture.prove_v3(&model_a, &artifact_a, &pk_a, [2, 3, 5, 7]);
        let (proof_b, in_b, out_b) = fixture.prove_v3(&model_b, &artifact_b, &pk_b, [2, 3, 5, 7]);

        // 1. Verificador padrão falha de forma fechada.
        assert!(matches!(
            ZkmlVerifier::new().verify(&proof_a, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem { .. })
        ));

        // 2. Backend configurado com SRS de cerimônia + registro verificado aceita prova válida.
        let srs = Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, fixture.srs_digest)
            .expect("SRS de cerimônia válido deve carregar");
        let mut registry = Halo2ModelRegistry::empty();
        registry
            .register(
                Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                    &artifact_a,
                    model_a.clone(),
                )
                .expect("VK do modelo A deve desserializar"),
            )
            .unwrap();
        registry
            .register(
                Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                    &artifact_b,
                    model_b.clone(),
                )
                .expect("VK do modelo B deve desserializar"),
            )
            .unwrap();

        let verifier =
            ZkmlVerifier::halo2_kzg(srs.clone(), registry).expect("backend Halo2 deve inicializar");
        assert!(verifier.verify(&proof_a, &in_d, &out_d).is_ok());
        assert!(verifier.verify(&proof_b, &in_b, &out_b).is_ok());

        // 3. Digest de saída forjado falha na verificação de emparelhamento SHPLONK.
        let forged_out = arkhe_core::hash_blake3(b"forged-output-digest");
        assert!(matches!(
            verifier.verify(&proof_a, &in_d, &forged_out),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. Prova adulterada falha na verificação criptográfica.
        let mut tampered = proof_a.clone();
        let last = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last] ^= 0xFF;
        assert!(matches!(
            verifier.verify(&tampered, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. Prova do modelo A não pode validar o model_commitment do modelo B (substituição de modelo).
        let mut cross_model = proof_a.clone();
        cross_model.model_commitment = artifact_b.model_commitment;
        assert!(matches!(
            verifier.verify(&cross_model, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 6. Envelopes legados `ARKHE-HALO2-KZG-v2` e `ARKHE-HALO2-v1` são sempre rejeitados.
        let mut legacy_v2 = proof_a.clone();
        legacy_v2.proof_bytes[..18].copy_from_slice(b"ARKHE-HALO2-KZG-v2");
        assert!(matches!(
            verifier.verify(&legacy_v2, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let mut legacy_v1 = b"ARKHE-HALO2-v1".to_vec();
        legacy_v1.extend_from_slice(artifact_a.vk_digest.as_bytes());
        legacy_v1.extend_from_slice(&[0xAA; 64]);
        let forged_v1 = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: artifact_a.model_commitment,
            proof_bytes: legacy_v1,
        };
        assert!(matches!(
            verifier.verify(&forged_v1, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 7. Registro vazio falha de forma fechada.
        let empty_verifier = ZkmlVerifier::halo2_kzg(srs, Halo2ModelRegistry::empty())
            .expect("backend vazio inicializa em modo fail-closed");
        assert!(matches!(
            empty_verifier.verify(&proof_a, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn halo2_backend_rejects_unpinned_srs_and_enforces_size_limits() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x22);
        let other_fixture = ExternalFixture::new(0x33);
        let model = QuantizedLinearParams::default();
        let (artifact, _) = fixture.compile_model(model.clone());

        // 1. SRS com digest divergente falha de forma fechada.
        let wrong_digest = arkhe_core::hash_blake3(b"unpinned-ceremony-srs");
        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, wrong_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 2. SRS ausente/vazio falha de forma fechada.
        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&[], fixture.srs_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 3. Artefato vinculado a outro SRS falha ao construir o backend.
        let other_srs =
            Halo2CeremonySrs::from_bytes(&other_fixture.srs_bytes, other_fixture.srs_digest)
                .expect("outro SRS válido");
        let verified_artifact =
            Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(&artifact, model)
                .expect("VK válida");
        let reg = Halo2ModelRegistry::new(vec![verified_artifact]).unwrap();
        assert!(matches!(
            Halo2ZkmlBackend::new(other_srs, reg),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. SRS com k > MAX_HALO2_K é rejeitado antes de qualquer alocação de memória.
        let fake_huge_k = (MAX_HALO2_K + 10).to_le_bytes();
        let fake_huge_digest = Halo2ModelArtifact::compute_srs_digest(&fake_huge_k);
        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&fake_huge_k, fake_huge_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. VerifyingKey acima do limite de tamanho falha sem pânico.
        let oversized_vk = vec![0x02u8; MAX_HALO2_VK_BYTES + 1];
        let oversized_artifact = Halo2ModelArtifact {
            model_commitment: arkhe_core::hash_blake3(b"oversized-model"),
            vk_digest: Halo2ModelArtifact::compute_vk_digest(&oversized_vk),
            vk_bytes: oversized_vk,
            circuit_k: 5,
            srs_digest: fixture.srs_digest,
        };
        assert!(matches!(
            Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                &oversized_artifact,
                QuantizedLinearParams::default(),
            ),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 6. Formato RawBytesUnchecked é rejeitado explicitamente.
        assert!(matches!(
            Halo2CeremonySrs::from_bytes_with_format(
                &fixture.srs_bytes,
                fixture.srs_digest,
                halo2_axiom::SerdeFormat::RawBytesUnchecked,
            ),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[test]
    fn halo2_kzg_payloads_always_fail_closed() {
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let mut legacy_payload = b"ARKHE-HALO2-v1".to_vec();
        legacy_payload.extend_from_slice(&[0xAA; 64]);
        let legacy_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: legacy_payload,
        };

        let mut v2_payload = b"ARKHE-HALO2-KZG-v2".to_vec();
        v2_payload.extend_from_slice(&[0xBB; 64]);
        let v2_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: v2_payload,
        };

        let verifier = ZkmlVerifier::new();
        assert_eq!(
            verifier.verify(&legacy_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );
        assert_eq!(
            verifier.verify(&v2_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn risc0_backend_rejects_forged_blake3_fake_receipt_groth16_and_untrusted_image_id() {
        use risc0_zkvm::sha::Digestible;
        use risc0_zkvm::{
            Digest as Risc0Digest, FakeReceipt, Groth16Receipt, Groth16ReceiptVerifierParameters,
            InnerReceipt, Journal, Receipt, ReceiptClaim,
        };

        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let risc0_id = Risc0Digest::from_bytes(*image_id.as_bytes());
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        // Verifica codificação e decodificação canônica do journal RISC0.
        let expected_journal = Risc0ZkmlJournal {
            model_commitment: model,
            input_digest: in_d,
            output_digest: out_d,
        };
        let journal_words =
            risc0_zkvm::serde::to_vec(&expected_journal).expect("serialização do journal RISC0");
        let journal_bytes: Vec<u8> = journal_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let decoded: Risc0ZkmlJournal = Journal::new(journal_bytes.clone())
            .decode()
            .expect("decodificação do journal RISC0");
        assert_eq!(decoded, expected_journal);

        let verifier = ZkmlVerifier::risc0_stark(vec![image_id]);

        // 1. Selo BLAKE3 forjado legado (`ARKHE-RISC0-v1`) é sempre rejeitado.
        let mut forged = b"ARKHE-RISC0-v1".to_vec();
        forged.extend_from_slice(image_id.as_bytes());
        forged.extend_from_slice(&[0xBB; 64]);
        let forged_proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: forged,
        };
        assert!(matches!(
            verifier.verify(&forged_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 2. FakeReceipt deve ser rejeitado mesmo com image_id autorizado (disable-dev-mode ativo).
        let claim = ReceiptClaim::ok(risc0_id, journal_bytes.clone());
        let fake_receipt = Receipt::new(
            InnerReceipt::Fake(FakeReceipt::new(claim.clone())),
            journal_bytes.clone(),
        );
        let fake_proof = Risc0ZkmlBackend::encode_receipt(image_id, model, &fake_receipt)
            .expect("empacotamento do envelope RISC0");
        assert!(matches!(
            verifier.verify(&fake_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 3. Groth16Receipt com selo forjado falha na verificação criptográfica real.
        let forged_groth16 = Receipt::new(
            InnerReceipt::Groth16(Groth16Receipt::new(
                vec![0x42; 256],
                claim.into(),
                Groth16ReceiptVerifierParameters::default().digest(),
            )),
            journal_bytes,
        );
        let forged_groth16_proof =
            Risc0ZkmlBackend::encode_receipt(image_id, model, &forged_groth16)
                .expect("empacotamento do envelope Groth16");
        assert!(matches!(
            verifier.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. image_id fora da lista de permissões é rejeitado antes da verificação criptográfica.
        let untrusted = ZkmlVerifier::risc0_stark(vec![arkhe_core::hash_blake3(b"other-image-id")]);
        assert!(matches!(
            untrusted.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. Lista de permissões vazia falha de forma fechada.
        let empty = ZkmlVerifier::risc0_stark(vec![]);
        assert!(matches!(
            empty.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[cfg(all(
        feature = "zkml-halo2",
        feature = "zkml-risc0",
        not(target_arch = "wasm32")
    ))]
    #[test]
    fn composite_backend_routes_halo2_and_risc0_with_mandatory_allowlists() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x44);
        let model_params = QuantizedLinearParams::default();
        let (artifact, pk) = fixture.compile_model(model_params.clone());
        let (halo2_proof, in_d, out_d) =
            fixture.prove_v3(&model_params, &artifact, &pk, [1, 2, 3, 4]);
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");

        let srs = Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, fixture.srs_digest)
            .expect("SRS de cerimônia válido");
        let registry = Halo2ModelRegistry::from_artifacts::<QuantizedLinearLayerCircuit>(
            std::slice::from_ref(&artifact),
            model_params,
        )
        .expect("registro de artefatos válido");

        let composite = ZkmlVerifier::composite(srs, registry, vec![image_id])
            .expect("verificador composto deve inicializar");

        assert!(composite.verify(&halo2_proof, &in_d, &out_d).is_ok());

        let forged_risc0 = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: artifact.model_commitment,
            proof_bytes: b"ARKHE-RISC0-v1forged".to_vec(),
        };
        assert!(matches!(
            composite.verify(&forged_risc0, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let unknown = ZkmlProof {
            proof_system: "Unknown-ZKP".into(),
            model_commitment: artifact.model_commitment,
            proof_bytes: vec![1, 2, 3],
        };
        assert_eq!(
            composite.verify(&unknown, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Unknown-ZKP".into(),
            })
        );
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn risc0_verifier_rejects_halo2_kzg_and_unknown_proof_systems_fail_closed() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let risc0_verifier = ZkmlVerifier::risc0_stark(vec![image_id]);

        let halo2_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged".to_vec(),
        };
        assert_eq!(
            risc0_verifier.verify(&halo2_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );

        let unknown = ZkmlProof {
            proof_system: "Unknown-ZKP".into(),
            model_commitment: model,
            proof_bytes: vec![1, 2, 3],
        };
        assert_eq!(
            risc0_verifier.verify(&unknown, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Unknown-ZKP".into(),
            })
        );
    }
}
