//! Interfaces canônicas de perfil criptográfico híbrido/PQC (`Ed25519` + `ML-DSA-65`)
//! e perfil TLS/mTLS com KEM híbrido pós-quântico (`X25519MLKEM768` / TLS 1.3).
//!
//! Toda operação FIPS 204 (`ML-DSA-65`) delega exclusivamente ao TCB compartilhado
//! [`arkhe_pqc_core`] e rejeita contexto FIPS 204 vazio de forma fail-closed.

use arkhe_pqc_core::{
    MlDsa65PrivateKey, MlDsa65PublicKey, PqcError, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use std::io::BufReader;
use std::sync::Arc;
use thiserror::Error;

/// Tamanho canônico de uma chave pública Ed25519 em bytes.
pub const ED25519_PK_LEN: usize = 32;
/// Tamanho canônico de uma assinatura Ed25519 em bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// Prefixo de 7 bytes para envelopes binários de assinatura PQC/híbrida (`ARKPQC1` + tag de perfil).
const SIG_ENVELOPE_MAGIC: &[u8; 7] = b"ARKPQC1";
/// Prefixo de 7 bytes para chaves públicas PQC/híbridas serializadas (`ARKPKV1` + tag de perfil).
const PK_MATERIAL_MAGIC: &[u8; 7] = b"ARKPKV1";

const PROFILE_TAG_ED25519_LEGACY: u8 = 0x01;
const PROFILE_TAG_HYBRID_ED25519_ML_DSA_65: u8 = 0x02;
const PROFILE_TAG_ML_DSA_65: u8 = 0x03;

/// Contexto FIPS 204 canônico para assinaturas híbridas genéricas (`spec/fips-204-contexts-v1.md`).
pub const JULES_PQC_HYBRID_CONTEXT: &[u8] = b"arkhe-hybrid-pqc-v1";
/// Contexto FIPS 204 não vazio para recibos e liberações do plano de segurança `arkhe-jules`.
pub const JULES_SAFETY_PLANE_FIPS204_CONTEXT: &[u8] = b"arkhe-jules-safety-plane-v1";
/// Contexto FIPS 204 não vazio para manifestos `TrustRootManifest` do `arkhe-jules`.
pub const JULES_TRUST_ROOT_FIPS204_CONTEXT: &[u8] = b"arkhe-jules-trust-root-v1";
/// Contexto FIPS 204 não vazio para ordens de quarentena L10 do `arkhe-jules`.
pub const JULES_L10_QUARANTINE_FIPS204_CONTEXT: &[u8] = b"arkhe-jules-l10-quarantine-v1";

/// Perfil criptográfico de assinatura suportado pela camada de contenção P0 do `arkhe-jules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureProfile {
    /// Perfil clássico legado (`Ed25519` isolado). Proibido sob [`PqcSignaturePolicy::PqcStrict`].
    #[serde(rename = "ED25519_LEGACY")]
    Ed25519Legacy,
    /// Perfil híbrido pós-quântico (`Ed25519` + `ML-DSA-65`), exigindo ambas as assinaturas.
    #[serde(rename = "HYBRID_ED25519_ML_DSA_65")]
    HybridEd25519MlDsa65,
    /// Perfil pós-quântico puro (`ML-DSA-65`, NIST FIPS 204 via `arkhe-pqc-core`).
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
}

impl SignatureProfile {
    /// Retorna o identificador textual canônico do perfil.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519Legacy => "ED25519_LEGACY",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
            Self::MlDsa65 => "ML_DSA_65",
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::Ed25519Legacy => PROFILE_TAG_ED25519_LEGACY,
            Self::HybridEd25519MlDsa65 => PROFILE_TAG_HYBRID_ED25519_ML_DSA_65,
            Self::MlDsa65 => PROFILE_TAG_ML_DSA_65,
        }
    }

    fn from_wire_tag(tag: u8) -> Result<Self, PqcCryptoError> {
        match tag {
            PROFILE_TAG_ED25519_LEGACY => Ok(Self::Ed25519Legacy),
            PROFILE_TAG_HYBRID_ED25519_ML_DSA_65 => Ok(Self::HybridEd25519MlDsa65),
            PROFILE_TAG_ML_DSA_65 => Ok(Self::MlDsa65),
            other => Err(PqcCryptoError::InvalidWireEncoding(format!(
                "tag de perfil criptográfico desconhecida: 0x{other:02x}"
            ))),
        }
    }
}

/// Política de aceitação de perfis de assinatura (`Transitional` vs `PqcStrict` pós-2028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PqcSignaturePolicy {
    /// Janela de transição: aceita `Ed25519Legacy`, `HybridEd25519MlDsa65` e `MlDsa65`.
    #[default]
    #[serde(rename = "transitional")]
    Transitional,
    /// Política `pqc_strict` / pós-2028: rejeita `Ed25519Legacy` de forma fail-closed.
    #[serde(rename = "pqc_strict")]
    PqcStrict,
}

impl PqcSignaturePolicy {
    /// Indica se o perfil é permitido sob esta política.
    #[must_use]
    pub const fn allows(self, profile: SignatureProfile) -> bool {
        match self {
            Self::Transitional => true,
            Self::PqcStrict => !matches!(profile, SignatureProfile::Ed25519Legacy),
        }
    }
}

/// Erros fail-closed das operações criptográficas híbridas/PQC.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PqcCryptoError {
    #[error("contexto FIPS 204 vazio é proibido (fail-closed)")]
    EmptyFips204Context,
    #[error(
        "downgrade clássico rejeitado pela política pqc_strict: perfil {profile:?} não permitido"
    )]
    ClassicDowngradeRejected { profile: SignatureProfile },
    #[error("divergência de perfil criptográfico: esperado {expected:?}, recebido {actual:?}")]
    ProfileMismatch {
        expected: SignatureProfile,
        actual: SignatureProfile,
    },
    #[error("chave pública Ed25519 ausente para o perfil {profile:?}")]
    MissingEd25519Key { profile: SignatureProfile },
    #[error("chave pública ML-DSA-65 ausente para o perfil {profile:?}")]
    MissingMlDsa65Key { profile: SignatureProfile },
    #[error("assinatura híbrida parcial rejeitada: assinatura Ed25519 ausente")]
    MissingEd25519Signature,
    #[error("assinatura híbrida parcial rejeitada: assinatura ML-DSA-65 ausente")]
    MissingMlDsa65Signature,
    #[error("chave Ed25519 inválida: {0}")]
    InvalidEd25519Key(String),
    #[error("chave ML-DSA-65 inválida: {0}")]
    InvalidMlDsa65Key(String),
    #[error("assinatura Ed25519 inválida")]
    InvalidEd25519Signature,
    #[error("assinatura ML-DSA-65 inválida: {0}")]
    InvalidMlDsa65Signature(String),
    #[error("codificação binária/hex de envelope PQC inválida: {0}")]
    InvalidWireEncoding(String),
}

/// Envelope canônico de assinatura suportando `Ed25519Legacy`, `HybridEd25519MlDsa65` e `MlDsa65`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcSignatureEnvelope {
    pub profile: SignatureProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_signature: Option<Vec<u8>>,
}

impl PqcSignatureEnvelope {
    /// Serializa o envelope para bytes canônicos.
    ///
    /// - `Ed25519Legacy` serializa nos 64 bytes brutos canônicos para preservar retrocompatibilidade.
    /// - `HybridEd25519MlDsa65` serializa como `ARKPQC1\x02 || ed25519(64B) || ml_dsa_65(3309B)`.
    /// - `MlDsa65` serializa como `ARKPQC1\x03 || ml_dsa_65(3309B)`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PqcCryptoError> {
        match self.profile {
            SignatureProfile::Ed25519Legacy => {
                let ed = self
                    .ed25519_signature
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingEd25519Signature)?;
                if ed.len() != ED25519_SIG_LEN {
                    return Err(PqcCryptoError::InvalidEd25519Signature);
                }
                Ok(ed.clone())
            }
            SignatureProfile::HybridEd25519MlDsa65 => {
                let ed = self
                    .ed25519_signature
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingEd25519Signature)?;
                let pq = self
                    .ml_dsa_65_signature
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Signature)?;
                if ed.len() != ED25519_SIG_LEN {
                    return Err(PqcCryptoError::InvalidEd25519Signature);
                }
                if pq.len() != ML_DSA_65_SIG_LEN {
                    return Err(PqcCryptoError::InvalidMlDsa65Signature(format!(
                        "comprimento inválido: esperado {ML_DSA_65_SIG_LEN}, recebido {}",
                        pq.len()
                    )));
                }
                let mut out = Vec::with_capacity(8 + ED25519_SIG_LEN + ML_DSA_65_SIG_LEN);
                out.extend_from_slice(SIG_ENVELOPE_MAGIC);
                out.push(self.profile.wire_tag());
                out.extend_from_slice(ed);
                out.extend_from_slice(pq);
                Ok(out)
            }
            SignatureProfile::MlDsa65 => {
                let pq = self
                    .ml_dsa_65_signature
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Signature)?;
                if pq.len() != ML_DSA_65_SIG_LEN {
                    return Err(PqcCryptoError::InvalidMlDsa65Signature(format!(
                        "comprimento inválido: esperado {ML_DSA_65_SIG_LEN}, recebido {}",
                        pq.len()
                    )));
                }
                let mut out = Vec::with_capacity(8 + ML_DSA_65_SIG_LEN);
                out.extend_from_slice(SIG_ENVELOPE_MAGIC);
                out.push(self.profile.wire_tag());
                out.extend_from_slice(pq);
                Ok(out)
            }
        }
    }

    /// Decodifica bytes brutos (64B Ed25519 legado ou envelope `ARKPQC1`) em [`PqcSignatureEnvelope`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcCryptoError> {
        if bytes.len() >= 8 && &bytes[..7] == SIG_ENVELOPE_MAGIC {
            let profile = SignatureProfile::from_wire_tag(bytes[7])?;
            let payload = &bytes[8..];
            return match profile {
                SignatureProfile::Ed25519Legacy => {
                    if payload.len() != ED25519_SIG_LEN {
                        return Err(PqcCryptoError::InvalidEd25519Signature);
                    }
                    Ok(Self {
                        profile,
                        ed25519_signature: Some(payload.to_vec()),
                        ml_dsa_65_signature: None,
                    })
                }
                SignatureProfile::HybridEd25519MlDsa65 => {
                    let expected = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;
                    if payload.len() != expected {
                        return Err(PqcCryptoError::InvalidWireEncoding(format!(
                            "envelope híbrido truncado ou inválido: esperado {expected} bytes, recebido {}",
                            payload.len()
                        )));
                    }
                    Ok(Self {
                        profile,
                        ed25519_signature: Some(payload[..ED25519_SIG_LEN].to_vec()),
                        ml_dsa_65_signature: Some(payload[ED25519_SIG_LEN..].to_vec()),
                    })
                }
                SignatureProfile::MlDsa65 => {
                    if payload.len() != ML_DSA_65_SIG_LEN {
                        return Err(PqcCryptoError::InvalidWireEncoding(format!(
                            "envelope ML-DSA-65 inválido: esperado {ML_DSA_65_SIG_LEN} bytes, recebido {}",
                            payload.len()
                        )));
                    }
                    Ok(Self {
                        profile,
                        ed25519_signature: None,
                        ml_dsa_65_signature: Some(payload.to_vec()),
                    })
                }
            };
        }

        if bytes.len() == ED25519_SIG_LEN {
            return Ok(Self {
                profile: SignatureProfile::Ed25519Legacy,
                ed25519_signature: Some(bytes.to_vec()),
                ml_dsa_65_signature: None,
            });
        }

        Err(PqcCryptoError::InvalidWireEncoding(format!(
            "tamanho de assinatura inválido ({} bytes)",
            bytes.len()
        )))
    }
}

/// Material de chave pública para verificação clássica, híbrida ou pós-quântica pura.
#[derive(Debug, Clone)]
pub struct PqcVerifyingKeyMaterial {
    pub profile: SignatureProfile,
    pub ed25519: Option<VerifyingKey>,
    pub ml_dsa_65: Option<MlDsa65PublicKey>,
}

impl PartialEq for PqcVerifyingKeyMaterial {
    fn eq(&self, other: &Self) -> bool {
        self.profile == other.profile
            && self.ed25519 == other.ed25519
            && self.ml_dsa_65.as_ref().map(MlDsa65PublicKey::to_bytes)
                == other.ml_dsa_65.as_ref().map(MlDsa65PublicKey::to_bytes)
    }
}

impl Eq for PqcVerifyingKeyMaterial {}

impl PqcVerifyingKeyMaterial {
    /// Constrói material de verificação clássico legado (`Ed25519Legacy`).
    #[must_use]
    pub fn ed25519_legacy(ed25519: VerifyingKey) -> Self {
        Self {
            profile: SignatureProfile::Ed25519Legacy,
            ed25519: Some(ed25519),
            ml_dsa_65: None,
        }
    }

    /// Constrói material de verificação híbrido (`HybridEd25519MlDsa65`).
    #[must_use]
    pub fn hybrid(ed25519: VerifyingKey, ml_dsa_65: MlDsa65PublicKey) -> Self {
        Self {
            profile: SignatureProfile::HybridEd25519MlDsa65,
            ed25519: Some(ed25519),
            ml_dsa_65: Some(ml_dsa_65),
        }
    }

    /// Constrói material de verificação pós-quântico puro (`MlDsa65`).
    #[must_use]
    pub fn ml_dsa_65(ml_dsa_65: MlDsa65PublicKey) -> Self {
        Self {
            profile: SignatureProfile::MlDsa65,
            ed25519: None,
            ml_dsa_65: Some(ml_dsa_65),
        }
    }

    /// Serializa a chave pública para bytes canônicos (`32B` para Ed25519 legado ou `ARKPKV1` para PQC).
    pub fn to_bytes(&self) -> Result<Vec<u8>, PqcCryptoError> {
        match self.profile {
            SignatureProfile::Ed25519Legacy => {
                let ed = self.ed25519.ok_or(PqcCryptoError::MissingEd25519Key {
                    profile: self.profile,
                })?;
                Ok(ed.to_bytes().to_vec())
            }
            SignatureProfile::HybridEd25519MlDsa65 => {
                let ed = self.ed25519.ok_or(PqcCryptoError::MissingEd25519Key {
                    profile: self.profile,
                })?;
                let pq = self
                    .ml_dsa_65
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Key {
                        profile: self.profile,
                    })?;
                let mut out = Vec::with_capacity(8 + ED25519_PK_LEN + ML_DSA_65_PK_LEN);
                out.extend_from_slice(PK_MATERIAL_MAGIC);
                out.push(self.profile.wire_tag());
                out.extend_from_slice(ed.as_bytes());
                out.extend_from_slice(&pq.to_bytes());
                Ok(out)
            }
            SignatureProfile::MlDsa65 => {
                let pq = self
                    .ml_dsa_65
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Key {
                        profile: self.profile,
                    })?;
                let mut out = Vec::with_capacity(8 + ML_DSA_65_PK_LEN);
                out.extend_from_slice(PK_MATERIAL_MAGIC);
                out.push(self.profile.wire_tag());
                out.extend_from_slice(&pq.to_bytes());
                Ok(out)
            }
        }
    }

    /// Serializa a chave pública em string hexadecimal minúscula.
    pub fn to_hex(&self) -> Result<String, PqcCryptoError> {
        Ok(hex::encode(self.to_bytes()?))
    }

    /// Decodifica bytes brutos (`32B` Ed25519 legado ou `ARKPKV1`) em [`PqcVerifyingKeyMaterial`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcCryptoError> {
        if bytes.len() >= 8 && &bytes[..7] == PK_MATERIAL_MAGIC {
            let profile = SignatureProfile::from_wire_tag(bytes[7])?;
            let payload = &bytes[8..];
            return match profile {
                SignatureProfile::Ed25519Legacy => {
                    let arr: [u8; ED25519_PK_LEN] = payload.try_into().map_err(|_| {
                        PqcCryptoError::InvalidEd25519Key(format!(
                            "esperado {ED25519_PK_LEN} bytes, recebido {}",
                            payload.len()
                        ))
                    })?;
                    let vk = VerifyingKey::from_bytes(&arr)
                        .map_err(|e| PqcCryptoError::InvalidEd25519Key(e.to_string()))?;
                    Ok(Self::ed25519_legacy(vk))
                }
                SignatureProfile::HybridEd25519MlDsa65 => {
                    let expected = ED25519_PK_LEN + ML_DSA_65_PK_LEN;
                    if payload.len() != expected {
                        return Err(PqcCryptoError::InvalidWireEncoding(format!(
                            "chave pública híbrida inválida: esperado {expected} bytes, recebido {}",
                            payload.len()
                        )));
                    }
                    let ed_arr: [u8; ED25519_PK_LEN] =
                        payload[..ED25519_PK_LEN].try_into().map_err(|_| {
                            PqcCryptoError::InvalidEd25519Key("fatia Ed25519 inválida".into())
                        })?;
                    let ed = VerifyingKey::from_bytes(&ed_arr)
                        .map_err(|e| PqcCryptoError::InvalidEd25519Key(e.to_string()))?;
                    let pq = MlDsa65PublicKey::from_bytes(&payload[ED25519_PK_LEN..])
                        .map_err(|e| PqcCryptoError::InvalidMlDsa65Key(e.to_string()))?;
                    Ok(Self::hybrid(ed, pq))
                }
                SignatureProfile::MlDsa65 => {
                    let pq = MlDsa65PublicKey::from_bytes(payload)
                        .map_err(|e| PqcCryptoError::InvalidMlDsa65Key(e.to_string()))?;
                    Ok(Self::ml_dsa_65(pq))
                }
            };
        }

        if bytes.len() == ED25519_PK_LEN {
            let arr: [u8; ED25519_PK_LEN] = bytes.try_into().map_err(|_| {
                PqcCryptoError::InvalidEd25519Key("comprimento Ed25519 inválido".into())
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .map_err(|e| PqcCryptoError::InvalidEd25519Key(e.to_string()))?;
            return Ok(Self::ed25519_legacy(vk));
        }

        Err(PqcCryptoError::InvalidWireEncoding(format!(
            "tamanho de chave pública inválido ({} bytes)",
            bytes.len()
        )))
    }

    /// Decodifica uma string hexadecimal em [`PqcVerifyingKeyMaterial`].
    pub fn from_hex(input: &str) -> Result<Self, PqcCryptoError> {
        let bytes = hex::decode(input.trim())
            .map_err(|e| PqcCryptoError::InvalidWireEncoding(e.to_string()))?;
        Self::from_bytes(&bytes)
    }

    /// Verifica `envelope` sobre `message` com separação de domínio `fips204_context` e política `policy`.
    ///
    /// Garantias fail-closed:
    /// - Rejeita `fips204_context` vazio para perfis PQC/híbridos (delegando também a `arkhe-pqc-core`).
    /// - Rejeita `Ed25519Legacy` quando `policy == PqcSignaturePolicy::PqcStrict`.
    /// - Rejeita divergência entre o perfil da chave e o perfil do envelope (impede downgrade).
    /// - No modo `HybridEd25519MlDsa65`, exige que **ambas** as assinaturas (`Ed25519` e `ML-DSA-65`)
    ///   estejam presentes e sejam criptograficamente válidas.
    pub fn verify_envelope(
        &self,
        message: &[u8],
        envelope: &PqcSignatureEnvelope,
        fips204_context: &[u8],
        policy: PqcSignaturePolicy,
    ) -> Result<(), PqcCryptoError> {
        if !policy.allows(self.profile) {
            return Err(PqcCryptoError::ClassicDowngradeRejected {
                profile: self.profile,
            });
        }
        if !policy.allows(envelope.profile) {
            return Err(PqcCryptoError::ClassicDowngradeRejected {
                profile: envelope.profile,
            });
        }
        if self.profile != envelope.profile {
            return Err(PqcCryptoError::ProfileMismatch {
                expected: self.profile,
                actual: envelope.profile,
            });
        }

        match self.profile {
            SignatureProfile::Ed25519Legacy => self.verify_ed25519_part(message, envelope),
            SignatureProfile::HybridEd25519MlDsa65 => {
                if fips204_context.is_empty() {
                    return Err(PqcCryptoError::EmptyFips204Context);
                }
                self.verify_ed25519_part(message, envelope)?;
                self.verify_ml_dsa_65_part(message, envelope, fips204_context)?;
                Ok(())
            }
            SignatureProfile::MlDsa65 => {
                if fips204_context.is_empty() {
                    return Err(PqcCryptoError::EmptyFips204Context);
                }
                self.verify_ml_dsa_65_part(message, envelope, fips204_context)
            }
        }
    }

    /// Decodifica `signature_bytes` e verifica sob `fips204_context` e `policy`.
    pub fn verify_bytes(
        &self,
        message: &[u8],
        signature_bytes: &[u8],
        fips204_context: &[u8],
        policy: PqcSignaturePolicy,
    ) -> Result<(), PqcCryptoError> {
        let envelope = PqcSignatureEnvelope::from_bytes(signature_bytes)?;
        self.verify_envelope(message, &envelope, fips204_context, policy)
    }

    fn verify_ed25519_part(
        &self,
        message: &[u8],
        envelope: &PqcSignatureEnvelope,
    ) -> Result<(), PqcCryptoError> {
        let vk = self.ed25519.ok_or(PqcCryptoError::MissingEd25519Key {
            profile: self.profile,
        })?;
        let sig_bytes = envelope
            .ed25519_signature
            .as_deref()
            .ok_or(PqcCryptoError::MissingEd25519Signature)?;
        let sig_arr: [u8; ED25519_SIG_LEN] = sig_bytes
            .try_into()
            .map_err(|_| PqcCryptoError::InvalidEd25519Signature)?;
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig)
            .map_err(|_| PqcCryptoError::InvalidEd25519Signature)
    }

    fn verify_ml_dsa_65_part(
        &self,
        message: &[u8],
        envelope: &PqcSignatureEnvelope,
        fips204_context: &[u8],
    ) -> Result<(), PqcCryptoError> {
        let pk = self
            .ml_dsa_65
            .as_ref()
            .ok_or(PqcCryptoError::MissingMlDsa65Key {
                profile: self.profile,
            })?;
        let sig_bytes = envelope
            .ml_dsa_65_signature
            .as_deref()
            .ok_or(PqcCryptoError::MissingMlDsa65Signature)?;
        pk.verify(message, sig_bytes, fips204_context)
            .map_err(|err| match err {
                PqcError::EmptyContext => PqcCryptoError::EmptyFips204Context,
                other => PqcCryptoError::InvalidMlDsa65Signature(other.to_string()),
            })
    }
}

/// Material de chave privada para assinatura clássica, híbrida ou pós-quântica pura.
pub struct PqcSigningKeyMaterial {
    pub profile: SignatureProfile,
    ed25519: Option<SigningKey>,
    ml_dsa_65: Option<MlDsa65PrivateKey>,
}

impl std::fmt::Debug for PqcSigningKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqcSigningKeyMaterial")
            .field("profile", &self.profile)
            .field("has_ed25519", &self.ed25519.is_some())
            .field("has_ml_dsa_65", &self.ml_dsa_65.is_some())
            .finish()
    }
}

impl PqcSigningKeyMaterial {
    /// Cria assinador clássico legado (`Ed25519Legacy`).
    #[must_use]
    pub fn ed25519_legacy(ed25519: SigningKey) -> Self {
        Self {
            profile: SignatureProfile::Ed25519Legacy,
            ed25519: Some(ed25519),
            ml_dsa_65: None,
        }
    }

    /// Cria assinador híbrido (`HybridEd25519MlDsa65`).
    #[must_use]
    pub fn hybrid(ed25519: SigningKey, ml_dsa_65: MlDsa65PrivateKey) -> Self {
        Self {
            profile: SignatureProfile::HybridEd25519MlDsa65,
            ed25519: Some(ed25519),
            ml_dsa_65: Some(ml_dsa_65),
        }
    }

    /// Cria assinador pós-quântico puro (`MlDsa65`).
    #[must_use]
    pub fn ml_dsa_65(ml_dsa_65: MlDsa65PrivateKey) -> Self {
        Self {
            profile: SignatureProfile::MlDsa65,
            ed25519: None,
            ml_dsa_65: Some(ml_dsa_65),
        }
    }

    /// Deriva o material de chave pública correspondente.
    pub fn verifying_key(&self) -> Result<PqcVerifyingKeyMaterial, PqcCryptoError> {
        let ed = self.ed25519.as_ref().map(SigningKey::verifying_key);
        let pq = self.ml_dsa_65.as_ref().map(MlDsa65PrivateKey::public_key);
        Ok(PqcVerifyingKeyMaterial {
            profile: self.profile,
            ed25519: ed,
            ml_dsa_65: pq,
        })
    }

    /// Assina `message` utilizando o perfil configurado e o contexto FIPS 204 não vazio.
    pub fn sign_envelope(
        &self,
        message: &[u8],
        fips204_context: &[u8],
    ) -> Result<PqcSignatureEnvelope, PqcCryptoError> {
        match self.profile {
            SignatureProfile::Ed25519Legacy => {
                let sk = self
                    .ed25519
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingEd25519Key {
                        profile: self.profile,
                    })?;
                Ok(PqcSignatureEnvelope {
                    profile: self.profile,
                    ed25519_signature: Some(sk.sign(message).to_bytes().to_vec()),
                    ml_dsa_65_signature: None,
                })
            }
            SignatureProfile::HybridEd25519MlDsa65 => {
                if fips204_context.is_empty() {
                    return Err(PqcCryptoError::EmptyFips204Context);
                }
                let ed_sk = self
                    .ed25519
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingEd25519Key {
                        profile: self.profile,
                    })?;
                let pq_sk = self
                    .ml_dsa_65
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Key {
                        profile: self.profile,
                    })?;
                let ed_sig = ed_sk.sign(message).to_bytes().to_vec();
                let pq_sig = pq_sk
                    .sign_deterministic(message, fips204_context)
                    .map_err(|err| match err {
                        PqcError::EmptyContext => PqcCryptoError::EmptyFips204Context,
                        other => PqcCryptoError::InvalidMlDsa65Signature(other.to_string()),
                    })?
                    .to_vec();
                Ok(PqcSignatureEnvelope {
                    profile: self.profile,
                    ed25519_signature: Some(ed_sig),
                    ml_dsa_65_signature: Some(pq_sig),
                })
            }
            SignatureProfile::MlDsa65 => {
                if fips204_context.is_empty() {
                    return Err(PqcCryptoError::EmptyFips204Context);
                }
                let pq_sk = self
                    .ml_dsa_65
                    .as_ref()
                    .ok_or(PqcCryptoError::MissingMlDsa65Key {
                        profile: self.profile,
                    })?;
                let pq_sig = pq_sk
                    .sign_deterministic(message, fips204_context)
                    .map_err(|err| match err {
                        PqcError::EmptyContext => PqcCryptoError::EmptyFips204Context,
                        other => PqcCryptoError::InvalidMlDsa65Signature(other.to_string()),
                    })?
                    .to_vec();
                Ok(PqcSignatureEnvelope {
                    profile: self.profile,
                    ed25519_signature: None,
                    ml_dsa_65_signature: Some(pq_sig),
                })
            }
        }
    }

    /// Assina `message` e serializa o envelope resultante em bytes canônicos.
    pub fn sign_bytes(
        &self,
        message: &[u8],
        fips204_context: &[u8],
    ) -> Result<Vec<u8>, PqcCryptoError> {
        self.sign_envelope(message, fips204_context)?.to_bytes()
    }
}

/// Perfil TLS/mTLS pós-quântico para negociação de troca de chaves (`X25519MLKEM768` / TLS 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TlsPqcProfile {
    /// TLS 1.3 priorizando o KEM híbrido `X25519MLKEM768` com fallback clássico de transição.
    #[default]
    #[serde(rename = "hybrid_x25519_mlkem768")]
    HybridX25519MlKem768,
    /// Política `pqc_strict` / pós-2028: somente TLS 1.3 e exclusivamente `X25519MLKEM768`.
    #[serde(rename = "pqc_strict_x25519_mlkem768_only")]
    PqcStrictX25519MlKem768Only,
}

/// Erros fail-closed na construção de configurações TLS/mTLS PQC com `rustls`.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TlsPqcConfigError {
    #[error("certificado(s) PEM de CA inválido(s): {0}")]
    InvalidCaPem(String),
    #[error("identidade PEM de cliente/servidor inválida: {0}")]
    InvalidIdentityPem(String),
    #[error("falha ao construir configuração TLS/mTLS PQC: {0}")]
    Rustls(String),
}

/// Constrói um [`rustls::crypto::CryptoProvider`] baseado em `aws-lc-rs` com suporte explícito
/// ao grupo de troca de chaves híbrido pós-quântico `X25519MLKEM768`.
#[must_use]
pub fn build_pqc_tls_crypto_provider(profile: TlsPqcProfile) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match profile {
        TlsPqcProfile::HybridX25519MlKem768 => vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        TlsPqcProfile::PqcStrictX25519MlKem768Only => {
            vec![aws_lc_rs::kx_group::X25519MLKEM768]
        }
    };
    provider
}

fn parse_pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsPqcConfigError> {
    let mut reader = BufReader::new(pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsPqcConfigError::InvalidCaPem(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsPqcConfigError::InvalidCaPem(
            "nenhum certificado X.509 encontrado no PEM".into(),
        ));
    }
    Ok(certs)
}

fn parse_pem_identity(
    identity_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsPqcConfigError> {
    let mut cert_reader = BufReader::new(identity_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsPqcConfigError::InvalidIdentityPem(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsPqcConfigError::InvalidIdentityPem(
            "nenhum certificado de cliente encontrado no PEM de identidade mTLS".into(),
        ));
    }
    let mut key_reader = BufReader::new(identity_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsPqcConfigError::InvalidIdentityPem(e.to_string()))?
        .ok_or_else(|| {
            TlsPqcConfigError::InvalidIdentityPem(
                "nenhuma chave privada encontrada no PEM de identidade mTLS".into(),
            )
        })?;
    Ok((certs, key))
}

/// Constrói [`rustls::ClientConfig`] em TLS 1.3 com suporte explícito a KEM híbrido
/// `X25519MLKEM768`, CA pinada opcional e autenticação mTLS opcional.
pub fn build_pqc_tls_client_config(
    profile: TlsPqcProfile,
    ca_cert_pem: Option<&[u8]>,
    client_identity_pem: Option<&[u8]>,
) -> Result<ClientConfig, TlsPqcConfigError> {
    let provider = Arc::new(build_pqc_tls_crypto_provider(profile));
    let mut root_store = RootCertStore::empty();
    if let Some(ca_pem) = ca_cert_pem {
        let certs = parse_pem_certs(ca_pem)?;
        let (added, _ignored) = root_store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(TlsPqcConfigError::InvalidCaPem(
                "nenhum certificado CA válido adicionado ao RootCertStore".into(),
            ));
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsPqcConfigError::Rustls(e.to_string()))?
        .with_root_certificates(root_store);

    let config = if let Some(identity_pem) = client_identity_pem {
        let (certs, key) = parse_pem_identity(identity_pem)?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| TlsPqcConfigError::InvalidIdentityPem(e.to_string()))?
    } else {
        builder.with_no_client_auth()
    };

    Ok(config)
}

/// Constrói [`rustls::ServerConfig`] em TLS 1.3 com suporte explícito a KEM híbrido
/// `X25519MLKEM768` e verificação mTLS opcional de clientes por CA.
pub fn build_pqc_tls_server_config(
    profile: TlsPqcProfile,
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<ServerConfig, TlsPqcConfigError> {
    let provider = Arc::new(build_pqc_tls_crypto_provider(profile));
    let certs = parse_pem_certs(server_cert_pem)
        .map_err(|e| TlsPqcConfigError::InvalidIdentityPem(e.to_string()))?;
    let mut key_reader = BufReader::new(server_key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsPqcConfigError::InvalidIdentityPem(e.to_string()))?
        .ok_or_else(|| {
            TlsPqcConfigError::InvalidIdentityPem(
                "nenhuma chave privada encontrada no PEM do servidor".into(),
            )
        })?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsPqcConfigError::Rustls(e.to_string()))?;

    let config = if let Some(ca_pem) = client_ca_pem {
        let ca_certs = parse_pem_certs(ca_pem)?;
        let mut root_store = RootCertStore::empty();
        let (added, _ignored) = root_store.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(TlsPqcConfigError::InvalidCaPem(
                "nenhum certificado CA de cliente válido encontrado".into(),
            ));
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| TlsPqcConfigError::Rustls(e.to_string()))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| TlsPqcConfigError::Rustls(e.to_string()))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TlsPqcConfigError::Rustls(e.to_string()))?
    };

    Ok(config)
}
