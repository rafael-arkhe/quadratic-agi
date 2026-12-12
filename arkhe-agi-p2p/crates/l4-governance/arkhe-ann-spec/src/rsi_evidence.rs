use crate::{AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, hash_domain, Digest32};
use arkhe_crypto::{
    verify_bip340_schnorr, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey,
    BIP340_PUBLIC_KEY_LEN, BIP340_SIGNATURE_LEN,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use k256::schnorr::SigningKey as SchnorrSigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Legacy v1 canonical RSI step-delta schema identifier (supported inside signed v2 envelopes).
pub const RSI_STEP_DELTA_SCHEMA_VERSION_V1: &str = "arkhe.rsi.step_delta.v1";

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Expected Nostr event kind for ARKHE RSI evidence telemetry.
pub const NOSTR_KIND_RSI_EVIDENCE: u64 = 39000;

/// Versioned canonical signed RSI evidence envelope schema identifier.
pub const RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION: &str = "arkhe.rsi.evidence_envelope.v2";

/// Domain separation tag for the canonical BLAKE3 envelope digest covering the full bundle.
pub const RSI_EVIDENCE_ENVELOPE_DOMAIN: &str = "ARKHE:RSI:EVIDENCE_BUNDLE:v2";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;
const I64_UPPER_BOUND_F64: f64 = 9_223_372_036_854_775_808.0; // 2^63

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RsiEvidenceError {
    #[error("versão de esquema não suportada: esperado {expected}, obtido {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },
    #[error("quasi_periodic_modulus inválido: deve ser > 0")]
    InvalidModulus,
    #[error("o pacote de evidências não contém registros de passo")]
    EmptySteps,
    #[error("metadado inválido no campo {field}: {reason}")]
    InvalidMetadata { field: &'static str, reason: String },
    #[error("inconsistência entre camadas no campo {field}: esperado {expected}, obtido {actual}")]
    CrossLayerMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("divergência de metadados entre camadas do pacote: {0}")]
    MetadataMismatch(String),
    #[error("limites de convergência inválidos no pacote ou política")]
    InvalidConvergenceBounds,
    #[error("os limites de convergência do pacote excedem o teto de política do nó")]
    PolicyCeilingExceeded,
    #[error("violação dos limites de convergência no passo {step}")]
    ConvergenceBoundsViolation { step: u64 },
    #[error("limites de convergência violados no passo {step}: {reason}")]
    ConvergenceBoundsExceeded { step: u64, reason: String },
    #[error("violação dos limites de convergência no passo {step}: {reason}")]
    ConvergenceViolation { step: u64, reason: String },
    #[error("erro de serialização canônica: {0}")]
    Serialization(String),
    #[error("resumo hexadecimal inválido para {field}: {reason}")]
    InvalidDigest { field: &'static str, reason: String },
    #[error("o passo {step} tem step_index inválido: esperado {expected}, obtido {actual}")]
    StepIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de metric_delta_hash no passo {step}")]
    MetricDeltaHashMismatch { step: u64 },
    #[error("divergência de delta_digest no passo {step}")]
    DeltaDigestMismatch { step: u64 },
    #[error("divergência de previous_accumulator_hash no passo {step}")]
    PreviousAccumulatorHashMismatch { step: u64 },
    #[error("divergência de winding_index no passo {step}: esperado {expected}, obtido {actual}")]
    WindingIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de accumulator_hash no passo {step}")]
    AccumulatorHashMismatch { step: u64 },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("ID do evento Nostr NIP-01 inválido")]
    InvalidNostrEventId,
    #[error("publicador Nostr não autorizado na lista de confiança: {0}")]
    UntrustedPublisher(String),
    #[error("chave pública Nostr não está presente na raiz confiável")]
    UntrustedNostrPubkey,
    #[error("assinatura BIP-340 Schnorr do evento Nostr inválida: {0}")]
    InvalidNostrSignature(String),
    #[error("telemetria nostr não assinada ou inválida segundo o esquema: {0}")]
    UnsignedOrUnboundTelemetry(String),
    #[error("divergência no resumo canônico do envelope de evidências")]
    EnvelopeDigestMismatch,
    #[error("chave pública do envelope não está presente nas raízes confiáveis fixadas")]
    UntrustedKey,
    #[error("assinatura do envelope de evidências inválida: {0}")]
    InvalidSignature(String),
    #[error("envelope de evidências RSI ausente")]
    MissingEvidenceEnvelope,
}

/// Fail-closed verification policy for signed v2 RSI evidence bundles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiVerificationPolicy {
    /// Allowlisted 64-char lowercase hex x-only secp256k1 publisher public keys.
    /// Empty allowlist fails closed.
    pub trusted_pubkeys: Vec<String>,
    /// Deterministic fixed-point convergence bounds enforced on every step.
    pub convergence_bounds: ConvergenceBounds,
}

impl RsiVerificationPolicy {
    pub fn new(trusted_pubkeys: Vec<String>, convergence_bounds: ConvergenceBounds) -> Self {
        Self {
            trusted_pubkeys,
            convergence_bounds,
        }
    }

    pub fn with_training_defaults(trusted_pubkeys: Vec<String>) -> Self {
        Self {
            trusted_pubkeys,
            convergence_bounds: ConvergenceBounds::rsi_training_default(),
        }
    }
}

/// Canonical step-delta payload (supports v1 and v2 fields).
///
/// Field declaration order is strictly lexicographical so `serde_json::to_vec`
/// produces byte-for-byte identical UTF-8 JSON to Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiStepDeltaPayload {
    pub effective_rank_e6: i64,
    pub entropy_e6: i64,
    pub grad_norm_e6: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_delta_e6: Option<i64>,
    pub loss_e6: i64,
    pub metric_delta_hash: String,
    pub mode: String,
    pub optimizer: String,
    pub param_delta_hash: String,
    pub purity_e6: i64,
    pub schema_version: String,
    pub script_version: String,
    pub step_index: u64,
    pub visibility_e6: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_norm_e6: Option<i64>,
}

#[derive(Serialize)]
struct CanonicalMetricsV1 {
    effective_rank_e6: i64,
    entropy_e6: i64,
    grad_norm_e6: i64,
    loss_e6: i64,
    purity_e6: i64,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalMetricsV2 {
    effective_rank_e6: i64,
    entropy_e6: i64,
    grad_norm_e6: i64,
    loss_delta_e6: i64,
    loss_e6: i64,
    purity_e6: i64,
    visibility_e6: i64,
    weight_norm_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrState<'a> {
    dim: u64,
    effective_rank_e6: i64,
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    timestamp: &'a str,
    version: &'a str,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrContent<'a> {
    accumulator_hash: Option<&'a str>,
    delta_bundle_digest: Option<&'a str>,
    dim: u64,
    effective_rank_e6: i64,
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    schema_version: Option<&'a str>,
    state_digest: Option<&'a str>,
    timestamp: &'a str,
    version: &'a str,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrEvent<'a> {
    content: CanonicalNostrContent<'a>,
    kind: u64,
}

#[derive(Serialize)]
struct CanonicalEvidenceBundle<'a> {
    dim: u64,
    final_accumulator_hash: &'a str,
    mode: &'a str,
    n_samples: u64,
    nostr_event: CanonicalNostrEvent<'a>,
    optimizer: &'a str,
    quasi_periodic_modulus: u64,
    schema_version: &'a str,
    script_version: &'a str,
    seed: u64,
    steps: &'a [RsiStepDeltaRecord],
}

#[derive(Serialize)]
struct CanonicalBundleHeader<'a> {
    dim: u64,
    mode: &'a str,
    n_samples: u64,
    optimizer: &'a str,
    quasi_periodic_modulus: u64,
    schema_version: &'a str,
    script_version: &'a str,
    seed: u64,
    step_count: u64,
}

impl RsiStepDeltaPayload {
    /// Serialize this payload to canonical compact UTF-8 JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, RsiEvidenceError> {
        serde_json::to_vec(self).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))
    }

    /// Recompute the canonical BLAKE3 digest of the scaled metric fields.
    pub fn compute_metric_delta_hash(&self) -> Result<Digest32, RsiEvidenceError> {
        let bytes = match (self.loss_delta_e6, self.weight_norm_e6) {
            (Some(loss_delta_e6), Some(weight_norm_e6)) => {
                let metrics = CanonicalMetricsV2 {
                    effective_rank_e6: self.effective_rank_e6,
                    entropy_e6: self.entropy_e6,
                    grad_norm_e6: self.grad_norm_e6,
                    loss_delta_e6,
                    loss_e6: self.loss_e6,
                    purity_e6: self.purity_e6,
                    visibility_e6: self.visibility_e6,
                    weight_norm_e6,
                };
                serde_json::to_vec(&metrics)
            }
            _ => {
                let metrics = CanonicalMetricsV1 {
                    effective_rank_e6: self.effective_rank_e6,
                    entropy_e6: self.entropy_e6,
                    grad_norm_e6: self.grad_norm_e6,
                    loss_e6: self.loss_e6,
                    purity_e6: self.purity_e6,
                    visibility_e6: self.visibility_e6,
                };
                serde_json::to_vec(&metrics)
            }
        }
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_blake3(&bytes))
    }

    /// Convert per-step fixed-point telemetry into deterministic [`StepMetrics`]
    /// for [`WindingAccumulatorState::wind_step`] convergence bound checks.
    pub fn to_step_metrics(
        &self,
        prev_loss_e6: Option<i64>,
        step: u64,
    ) -> Result<StepMetrics, RsiEvidenceError> {
        if self.grad_norm_e6 < 0 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "grad_norm_e6 negativo".to_string(),
            });
        }
        let raw_norm = self.weight_norm_e6.unwrap_or(self.grad_norm_e6);
        let weight_norm_fp =
            u64::try_from(raw_norm).map_err(|_| RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "grad_norm_e6 / weight_norm_e6 negativo".to_string(),
            })?;
        let entropy_fp =
            u64::try_from(self.entropy_e6).map_err(|_| RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "entropy_e6 negativo".to_string(),
            })?;
        let loss_delta_fp = match self.loss_delta_e6 {
            Some(delta) => delta,
            None => match prev_loss_e6 {
                Some(prev) => self.loss_e6.checked_sub(prev).ok_or_else(|| {
                    RsiEvidenceError::ConvergenceViolation {
                        step,
                        reason: "estouro aritmético no delta de perda".to_string(),
                    }
                })?,
                None => 0,
            },
        };
        Ok(StepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiStepDeltaRecord {
    pub accumulator_hash: String,
    pub delta_digest: String,
    pub payload: RsiStepDeltaPayload,
    pub previous_accumulator_hash: String,
    pub winding_index: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiNostrContent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accumulator_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_header_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bundle_digest: Option<String>,
    pub dim: u64,
    pub effective_rank: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lambda_ratio: Option<f64>,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    pub purity: f64,
    pub s_measure: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_digest: Option<String>,
    pub timestamp: String,
    pub version: String,
    pub visibility: f64,
}

/// Supports both structured JSON object `content` (v1/v2 envelopes) and NIP-01 JSON string `content`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RsiNostrEventContent {
    Structured(Box<RsiNostrContent>),
    JsonString(String),
}

impl From<RsiNostrContent> for RsiNostrEventContent {
    fn from(value: RsiNostrContent) -> Self {
        Self::Structured(Box::new(value))
    }
}

impl From<String> for RsiNostrEventContent {
    fn from(value: String) -> Self {
        Self::JsonString(value)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiNostrEvent {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pubkey: String,
    #[serde(default)]
    pub created_at: u64,
    pub kind: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Vec<String>>,
    pub content: RsiNostrEventContent,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl RsiNostrEvent {
    /// Creates an unsigned structured `kind:39000` event (used inside `SignedRsiEvidenceEnvelope`).
    pub fn structured(kind: u64, content: RsiNostrContent) -> Self {
        Self {
            id: String::new(),
            pubkey: String::new(),
            created_at: 0,
            kind,
            tags: Vec::new(),
            content: RsiNostrEventContent::Structured(Box::new(content)),
            sig: String::new(),
            signature: None,
        }
    }

    /// Parses the event content into [`RsiNostrContent`] regardless of whether it was
    /// serialized as a structured JSON object or a NIP-01 JSON string.
    pub fn parsed_content(&self) -> Result<RsiNostrContent, RsiEvidenceError> {
        match &self.content {
            RsiNostrEventContent::Structured(c) => Ok((**c).clone()),
            RsiNostrEventContent::JsonString(s) => serde_json::from_str(s)
                .map_err(|e| RsiEvidenceError::UnsignedOrUnboundTelemetry(e.to_string())),
        }
    }

    /// Computes the canonical NIP-01 SHA-256 event ID over
    /// `[0, pubkey, created_at, kind, tags, content_string]`.
    pub fn compute_nip01_id(&self) -> Result<Digest32, RsiEvidenceError> {
        let content_str = match &self.content {
            RsiNostrEventContent::JsonString(s) => s.clone(),
            RsiNostrEventContent::Structured(c) => serde_json::to_string(c)
                .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?,
        };
        let payload = serde_json::to_vec(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &content_str,
        ))
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        let hash = Sha256::digest(&payload);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&hash);
        Ok(Digest32(bytes))
    }

    /// Signs a NIP-01 `kind:39000` event using a 32-byte secp256k1 private key (BIP-340 Schnorr).
    pub fn sign_nip01(
        content: &RsiNostrContent,
        secret_key_bytes: &[u8; 32],
        created_at: u64,
        tags: Vec<Vec<String>>,
    ) -> Result<Self, RsiEvidenceError> {
        let signing_key = SchnorrSigningKey::from_bytes(secret_key_bytes)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        let content_str = serde_json::to_string(content)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        let mut ev = Self {
            id: String::new(),
            pubkey,
            created_at,
            kind: NOSTR_KIND_RSI_EVIDENCE,
            tags,
            content: RsiNostrEventContent::JsonString(content_str),
            sig: String::new(),
            signature: None,
        };
        let id_digest = ev.compute_nip01_id()?;
        ev.id = id_digest.to_hex();
        let sig = signing_key
            .sign_prehash_with_aux_rand(id_digest.as_bytes(), &[0u8; 32])
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        ev.sig = hex::encode(sig.to_bytes());
        Ok(ev)
    }

    /// Verifies the NIP-01 SHA-256 event ID, allowlisted x-only pubkey, and BIP-340 Schnorr signature.
    pub fn verify_nip01(
        &self,
        trusted_pubkeys_hex: &[String],
    ) -> Result<Digest32, RsiEvidenceError> {
        if self.pubkey.is_empty() || self.sig.is_empty() || self.id.is_empty() {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "missing NIP-01 id, pubkey, or sig".to_string(),
            ));
        }

        let pubkey_bytes =
            parse_fixed_lowercase_hex::<BIP340_PUBLIC_KEY_LEN>("nostr_event.pubkey", &self.pubkey)?;
        if trusted_pubkeys_hex.is_empty() || !trusted_pubkeys_hex.iter().any(|k| k == &self.pubkey)
        {
            return Err(RsiEvidenceError::UntrustedPublisher(self.pubkey.clone()));
        }

        let declared_id = parse_fixed_lowercase_hex::<32>("nostr_event.id", &self.id)?;
        let computed_id = self.compute_nip01_id()?;
        if &declared_id != computed_id.as_bytes() {
            return Err(RsiEvidenceError::InvalidNostrSignature(
                "NIP-01 event id mismatch".to_string(),
            ));
        }

        let sig_bytes =
            parse_fixed_lowercase_hex::<BIP340_SIGNATURE_LEN>("nostr_event.sig", &self.sig)?;
        verify_bip340_schnorr(&pubkey_bytes, computed_id.as_bytes(), &sig_bytes)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;

        Ok(computed_id)
    }
}

fn parse_fixed_lowercase_hex<const N: usize>(
    field: &'static str,
    hex_str: &str,
) -> Result<[u8; N], RsiEvidenceError> {
    if hex_str.len() != N * 2
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: format!("expected {} lowercase hex characters", N * 2),
        });
    }
    let decoded = hex::decode(hex_str).map_err(|e| RsiEvidenceError::InvalidDigest {
        field,
        reason: e.to_string(),
    })?;
    decoded
        .try_into()
        .map_err(|_| RsiEvidenceError::InvalidDigest {
            field,
            reason: format!("expected {N} bytes"),
        })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiEvidenceBundle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convergence_bounds: Option<ConvergenceBounds>,
    pub dim: u64,
    pub final_accumulator_hash: String,
    pub mode: String,
    pub n_samples: u64,
    pub nostr_event: RsiNostrEvent,
    pub optimizer: String,
    pub quasi_periodic_modulus: u64,
    pub schema_version: String,
    pub script_version: String,
    pub seed: u64,
    pub steps: Vec<RsiStepDeltaRecord>,
}

/// Ed25519 producer attestation over the domain-separated canonical envelope digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ed25519Attestation {
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Lowercase hex-encoded 64-byte Ed25519 signature.
    pub signature_hex: String,
}

/// Cryptographic attestation sealing a [`SignedRsiEvidenceEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub enum RsiEnvelopeAttestation {
    Ed25519(Ed25519Attestation),
    Hybrid(DistributedHybridSignature),
}

/// Externally pinned trust roots required to verify a [`SignedRsiEvidenceEnvelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RsiTrustRoots {
    pub ed25519_keys: Vec<[u8; 32]>,
    pub pqc_keys: Vec<MlDsa65PublicKey>,
}

impl RsiTrustRoots {
    pub fn ed25519_only(ed25519_keys: Vec<[u8; 32]>) -> Self {
        Self {
            ed25519_keys,
            pqc_keys: Vec::new(),
        }
    }

    pub fn hybrid(pqc_keys: Vec<MlDsa65PublicKey>, ed25519_keys: Vec<[u8; 32]>) -> Self {
        Self {
            ed25519_keys,
            pqc_keys,
        }
    }
}

/// Versioned cryptographic envelope authenticating an entire [`RsiEvidenceBundle`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedRsiEvidenceEnvelope {
    pub attestation: RsiEnvelopeAttestation,
    pub bundle: RsiEvidenceBundle,
    pub envelope_digest: String,
    pub schema_version: String,
}

impl SignedRsiEvidenceEnvelope {
    /// Seals a verified or candidate [`RsiEvidenceBundle`] with an Ed25519 producer key.
    pub fn sign_ed25519(
        bundle: RsiEvidenceBundle,
        signing_key: &SigningKey,
    ) -> Result<Self, RsiEvidenceError> {
        let digest = compute_envelope_digest(&bundle)?;
        let signature = signing_key.sign(digest.as_bytes());
        Ok(Self {
            attestation: RsiEnvelopeAttestation::Ed25519(Ed25519Attestation {
                public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
                signature_hex: hex::encode(signature.to_bytes()),
            }),
            bundle,
            envelope_digest: digest.to_hex(),
            schema_version: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
        })
    }

    /// Seals an [`RsiEvidenceBundle`] with a post-quantum ML-DSA-65 + Ed25519 hybrid signature.
    pub fn sign_hybrid(
        bundle: RsiEvidenceBundle,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<Self, RsiEvidenceError> {
        let digest = compute_envelope_digest(&bundle)?;
        let hybrid = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(Self {
            attestation: RsiEnvelopeAttestation::Hybrid(hybrid),
            bundle,
            envelope_digest: digest.to_hex(),
            schema_version: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
        })
    }

    /// Verifies the envelope digest, cryptographic attestation against pinned trust roots,
    /// cross-layer bundle metadata, step-delta chain, and convergence bounds.
    pub fn verify_against(
        &self,
        trust_roots: &RsiTrustRoots,
        bounds: ConvergenceBounds,
    ) -> Result<WindingAccumulatorState, RsiEvidenceError> {
        verify_signed_rsi_evidence_envelope(self, trust_roots, bounds)
    }
}

/// Verified outcome returned after full v2 RSI evidence bundle verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRsiBundle {
    pub accumulator: WindingAccumulatorState,
    pub final_accumulator_hash: Digest32,
    pub delta_bundle_digest: Digest32,
    pub bundle_header_digest: Digest32,
    pub nostr_event_id: Digest32,
    pub publisher_pubkey: String,
    pub created_at: u64,
}

fn parse_digest(field: &'static str, hex_str: &str) -> Result<Digest32, RsiEvidenceError> {
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: "expected 64 lowercase hex characters".to_string(),
        });
    }
    Digest32::from_hex(hex_str).map_err(|e| RsiEvidenceError::InvalidDigest {
        field,
        reason: e.to_string(),
    })
}

fn scale_metric(value: f64) -> Result<i64, RsiEvidenceError> {
    if !value.is_finite() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "non-finite metric in nostr_event".to_string(),
        ));
    }
    let scaled = (value * METRIC_SCALE).round_ties_even();
    if !scaled.is_finite() || scaled < (i64::MIN as f64) || scaled >= I64_UPPER_BOUND_F64 {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "metric out of i64 range in nostr_event".to_string(),
        ));
    }
    Ok(scaled as i64)
}

/// Compute the deterministic BLAKE3 digest over canonical `convergence_bounds` JSON.
pub fn compute_policy_digest(bounds: &ConvergenceBounds) -> Result<Digest32, RsiEvidenceError> {
    bounds
        .validate()
        .map_err(|_| RsiEvidenceError::InvalidConvergenceBounds)?;
    let bytes =
        serde_json::to_vec(bounds).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Computes the canonical BLAKE3 digest covering all telemetry fields in `RsiNostrContent`,
/// including `timestamp` and optional `lambda_ratio`.
pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "empty nostr_event timestamp".to_string(),
        ));
    }
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical = CanonicalNostrState {
        dim: content.dim,
        effective_rank_e6: scale_metric(content.effective_rank)?,
        lambda_ratio_e6,
        mode: &content.mode,
        purity_e6: scale_metric(content.purity)?,
        s_measure_e6: scale_metric(content.s_measure)?,
        timestamp: &content.timestamp,
        version: &content.version,
        visibility_e6: scale_metric(content.visibility)?,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Computes the canonical BLAKE3 digest authenticating all top-level metadata in `RsiEvidenceBundle`.
pub fn compute_bundle_header_digest(
    bundle: &RsiEvidenceBundle,
) -> Result<Digest32, RsiEvidenceError> {
    let header = CanonicalBundleHeader {
        dim: bundle.dim,
        mode: &bundle.mode,
        n_samples: bundle.n_samples,
        optimizer: &bundle.optimizer,
        quasi_periodic_modulus: bundle.quasi_periodic_modulus,
        schema_version: &bundle.schema_version,
        script_version: &bundle.script_version,
        seed: bundle.seed,
        step_count: bundle.steps.len() as u64,
    };
    let bytes =
        serde_json::to_vec(&header).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Computes the domain-separated BLAKE3 digest (`ARKHE:RSI:EVIDENCE_BUNDLE:v2`)
/// over all top-level metadata, step records, and `nostr_event` fields.
pub fn compute_envelope_digest(bundle: &RsiEvidenceBundle) -> Result<Digest32, RsiEvidenceError> {
    let content = bundle.nostr_event.parsed_content()?;
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical_bundle = CanonicalEvidenceBundle {
        dim: bundle.dim,
        final_accumulator_hash: &bundle.final_accumulator_hash,
        mode: &bundle.mode,
        n_samples: bundle.n_samples,
        nostr_event: CanonicalNostrEvent {
            content: CanonicalNostrContent {
                accumulator_hash: content.accumulator_hash.as_deref(),
                delta_bundle_digest: content.delta_bundle_digest.as_deref(),
                dim: content.dim,
                effective_rank_e6: scale_metric(content.effective_rank)?,
                lambda_ratio_e6,
                mode: &content.mode,
                purity_e6: scale_metric(content.purity)?,
                s_measure_e6: scale_metric(content.s_measure)?,
                schema_version: content.schema_version.as_deref(),
                state_digest: content.state_digest.as_deref(),
                timestamp: &content.timestamp,
                version: &content.version,
                visibility_e6: scale_metric(content.visibility)?,
            },
            kind: bundle.nostr_event.kind,
        },
        optimizer: &bundle.optimizer,
        quasi_periodic_modulus: bundle.quasi_periodic_modulus,
        schema_version: &bundle.schema_version,
        script_version: &bundle.script_version,
        seed: bundle.seed,
        steps: &bundle.steps,
    };
    let bytes = serde_json::to_vec(&canonical_bundle)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_domain(RSI_EVIDENCE_ENVELOPE_DOMAIN, &bytes))
}

/// Extracts real fixed-point `StepMetrics` from `RsiStepDeltaPayload`.
pub fn extract_step_metrics(
    payload: &RsiStepDeltaPayload,
    previous_loss_e6: Option<i64>,
) -> Result<StepMetrics, RsiEvidenceError> {
    payload.to_step_metrics(previous_loss_e6, payload.step_index)
}

fn describe_convergence_breach(metrics: &StepMetrics, bounds: &ConvergenceBounds) -> String {
    if metrics.weight_norm_fp > bounds.max_weight_norm_fp {
        format!(
            "grad_norm_e6 / weight_norm_fp ({}) excede max_weight_norm_fp ({})",
            metrics.weight_norm_fp, bounds.max_weight_norm_fp
        )
    } else if metrics.loss_delta_fp > bounds.max_loss_delta_fp {
        format!(
            "loss_delta_e6 ({}) excede max_loss_delta_fp ({})",
            metrics.loss_delta_fp, bounds.max_loss_delta_fp
        )
    } else if metrics.entropy_fp < bounds.min_entropy_fp {
        format!(
            "entropy_e6 ({}) abaixo de min_entropy_fp ({})",
            metrics.entropy_fp, bounds.min_entropy_fp
        )
    } else if metrics.entropy_fp > bounds.max_entropy_fp {
        format!(
            "entropy_e6 ({}) excede max_entropy_fp ({})",
            metrics.entropy_fp, bounds.max_entropy_fp
        )
    } else {
        "limites de convergência violados".to_string()
    }
}

/// Verifies a [`SignedRsiEvidenceEnvelope`] against externally pinned trust roots
/// and convergence bounds, failing closed on empty trust roots, untrusted keys,
/// invalid signatures, digest mismatches, metadata drift, or convergence breaches.
pub fn verify_signed_rsi_evidence_envelope(
    envelope: &SignedRsiEvidenceEnvelope,
    trust_roots: &RsiTrustRoots,
    bounds: ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if envelope.schema_version != RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
            actual: envelope.schema_version.clone(),
        });
    }

    let declared_digest = parse_digest("envelope_digest", &envelope.envelope_digest)?;
    let computed_digest = compute_envelope_digest(&envelope.bundle)?;
    if declared_digest != computed_digest {
        return Err(RsiEvidenceError::EnvelopeDigestMismatch);
    }

    match &envelope.attestation {
        RsiEnvelopeAttestation::Ed25519(att) => {
            if trust_roots.ed25519_keys.is_empty() {
                return Err(RsiEvidenceError::UntrustedKey);
            }
            let pk_vec = hex::decode(&att.public_key_hex)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let pk_bytes: [u8; 32] = pk_vec.try_into().map_err(|_| {
                RsiEvidenceError::InvalidSignature(
                    "comprimento de chave pública Ed25519 inválido".to_string(),
                )
            })?;
            let Some(pinned_pk) = trust_roots.ed25519_keys.iter().find(|k| *k == &pk_bytes) else {
                return Err(RsiEvidenceError::UntrustedKey);
            };

            let sig_vec = hex::decode(&att.signature_hex)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
                RsiEvidenceError::InvalidSignature(
                    "comprimento de assinatura Ed25519 inválido".to_string(),
                )
            })?;

            let verifying_key = VerifyingKey::from_bytes(pinned_pk)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let signature = Signature::from_bytes(&sig_bytes);
            verifying_key
                .verify_strict(computed_digest.as_bytes(), &signature)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
        }
        RsiEnvelopeAttestation::Hybrid(hybrid) => {
            hybrid
                .verify_against(
                    computed_digest.as_bytes(),
                    &trust_roots.pqc_keys,
                    &trust_roots.ed25519_keys,
                )
                .map_err(|e| match e {
                    arkhe_crypto::CryptoError::UntrustedKey => RsiEvidenceError::UntrustedKey,
                    other => RsiEvidenceError::InvalidSignature(other.to_string()),
                })?;
        }
    }

    verify_rsi_evidence_bundle_with_bounds(&envelope.bundle, &bounds)
}

/// Convenience wrapper using [`ConvergenceBounds::rsi_training_default`] with an explicit
/// allowlist of trusted publisher public keys (fail-closed if empty).
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    trusted_pubkeys: &[String],
) -> Result<VerifiedRsiBundle, RsiEvidenceError> {
    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys.to_vec());
    verify_rsi_evidence_bundle_with_policy(bundle, &policy)
}

/// Replay a signed v2 canonical RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// enforcing NIP-01 BIP-340 authentication, publisher allowlist, cross-layer metadata integrity,
/// optional `bundle_header_digest`/`policy_digest`, and real `StepMetrics` convergence bounds.
pub fn verify_rsi_evidence_bundle_with_policy(
    bundle: &RsiEvidenceBundle,
    policy: &RsiVerificationPolicy,
) -> Result<VerifiedRsiBundle, RsiEvidenceError> {
    if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.nostr_event.kind != NOSTR_KIND_RSI_EVIDENCE {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }

    let nostr_event_id = bundle.nostr_event.verify_nip01(&policy.trusted_pubkeys)?;

    let effective_bounds = if let Some(committed) = bundle.convergence_bounds {
        committed
            .is_within_policy(&policy.convergence_bounds)
            .map_err(|_| RsiEvidenceError::PolicyCeilingExceeded)?;
        committed
    } else {
        policy.convergence_bounds
    };

    let (accumulator, delta_bundle_digest) = verify_bundle_core(bundle, &effective_bounds, true)?;

    let bundle_header_digest = compute_bundle_header_digest(bundle)?;
    let content = bundle.nostr_event.parsed_content()?;
    if let Some(declared_header) = content.bundle_header_digest.as_deref() {
        let parsed = parse_digest("nostr_event.bundle_header_digest", declared_header)?;
        if parsed != bundle_header_digest {
            return Err(RsiEvidenceError::MetadataMismatch(
                "nostr bundle_header_digest mismatch".to_string(),
            ));
        }
    }

    Ok(VerifiedRsiBundle {
        final_accumulator_hash: accumulator.accumulator_hash(),
        accumulator,
        delta_bundle_digest,
        bundle_header_digest,
        nostr_event_id,
        publisher_pubkey: bundle.nostr_event.pubkey.clone(),
        created_at: bundle.nostr_event.created_at,
    })
}

/// Replay a canonical RSI step-delta evidence bundle (v1 or v2) through `WindingAccumulatorState`
/// enforcing caller-specified [`ConvergenceBounds`] on the real step metrics extracted from each
/// [`RsiStepDeltaPayload`] without requiring NIP-01 trust roots.
pub fn verify_rsi_evidence_bundle_with_bounds(
    bundle: &RsiEvidenceBundle,
    bounds: &ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    let (acc, _) = verify_bundle_core(bundle, bounds, false)?;
    Ok(acc)
}

fn verify_bundle_core(
    bundle: &RsiEvidenceBundle,
    bounds: &ConvergenceBounds,
    require_v2: bool,
) -> Result<(WindingAccumulatorState, Digest32), RsiEvidenceError> {
    let valid_schema = if require_v2 {
        bundle.schema_version == RSI_STEP_DELTA_SCHEMA_VERSION
    } else {
        bundle.schema_version == RSI_STEP_DELTA_SCHEMA_VERSION
            || bundle.schema_version == RSI_STEP_DELTA_SCHEMA_VERSION_V1
    };
    if !valid_schema {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.dim == 0 {
        return Err(RsiEvidenceError::InvalidMetadata {
            field: "dim",
            reason: "deve ser > 0".to_string(),
        });
    }
    if bundle.n_samples == 0 {
        return Err(RsiEvidenceError::InvalidMetadata {
            field: "n_samples",
            reason: "deve ser > 0".to_string(),
        });
    }
    if bundle.quasi_periodic_modulus == 0 {
        return Err(RsiEvidenceError::InvalidModulus);
    }
    if bundle.steps.is_empty() {
        return Err(RsiEvidenceError::EmptySteps);
    }

    bounds
        .validate()
        .map_err(|_| RsiEvidenceError::ConvergenceViolation {
            step: 0,
            reason: format!(
                "min_entropy_fp ({}) excede max_entropy_fp ({})",
                bounds.min_entropy_fp, bounds.max_entropy_fp
            ),
        })?;

    if let Some(committed) = bundle.convergence_bounds {
        committed
            .is_within_policy(bounds)
            .map_err(|_| RsiEvidenceError::PolicyCeilingExceeded)?;
    }

    let effective_bounds = bundle.convergence_bounds.unwrap_or(*bounds);
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        effective_bounds,
    )
    .map_err(|err| match err {
        AnnSpecError::ZeroModulus => RsiEvidenceError::InvalidModulus,
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::InvalidConvergenceBounds,
        _ => RsiEvidenceError::EmptySteps,
    })?;

    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);
    let mut prev_loss_e6: Option<i64> = None;

    for (idx, record) in bundle.steps.iter().enumerate() {
        let expected_step = (idx + 1) as u64;
        if record.payload.schema_version != bundle.schema_version {
            return Err(RsiEvidenceError::UnsupportedSchemaVersion {
                expected: bundle.schema_version.clone(),
                actual: record.payload.schema_version.clone(),
            });
        }
        if record.payload.step_index != expected_step {
            return Err(RsiEvidenceError::StepIndexMismatch {
                step: expected_step,
                expected: expected_step,
                actual: record.payload.step_index,
            });
        }

        // Cross-layer equality checks between top-level bundle metadata and step payload
        if record.payload.mode != bundle.mode {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.mode",
                expected: bundle.mode.clone(),
                actual: record.payload.mode.clone(),
            });
        }
        if record.payload.optimizer != bundle.optimizer {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.optimizer",
                expected: bundle.optimizer.clone(),
                actual: record.payload.optimizer.clone(),
            });
        }
        if record.payload.script_version != bundle.script_version {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.script_version",
                expected: bundle.script_version.clone(),
                actual: record.payload.script_version.clone(),
            });
        }

        parse_digest("param_delta_hash", &record.payload.param_delta_hash)?;

        let declared_metric_hash =
            parse_digest("metric_delta_hash", &record.payload.metric_delta_hash)?;
        let computed_metric_hash = record.payload.compute_metric_delta_hash()?;
        if declared_metric_hash != computed_metric_hash {
            return Err(RsiEvidenceError::MetricDeltaHashMismatch {
                step: expected_step,
            });
        }

        let canonical_delta = record.payload.to_canonical_json_bytes()?;
        let computed_delta_digest = hash_blake3(&canonical_delta);
        let declared_delta_digest = parse_digest("delta_digest", &record.delta_digest)?;
        if declared_delta_digest != computed_delta_digest {
            return Err(RsiEvidenceError::DeltaDigestMismatch {
                step: expected_step,
            });
        }
        concatenated_delta_digests.extend_from_slice(computed_delta_digest.as_bytes());

        let declared_prev_hash = parse_digest(
            "previous_accumulator_hash",
            &record.previous_accumulator_hash,
        )?;
        if declared_prev_hash != acc.accumulator_hash() {
            return Err(RsiEvidenceError::PreviousAccumulatorHashMismatch {
                step: expected_step,
            });
        }

        let step_metrics = record
            .payload
            .to_step_metrics(prev_loss_e6, expected_step)?;
        prev_loss_e6 = Some(record.payload.loss_e6);

        let prev_hash = acc.accumulator_hash();
        let next_hash =
            acc.wind_step(&canonical_delta, &step_metrics)
                .map_err(|err| match err {
                    AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                        reason: describe_convergence_breach(&step_metrics, &effective_bounds),
                    },
                    _ => RsiEvidenceError::StateTransitionVerificationFailed {
                        step: expected_step,
                    },
                })?;

        if record.winding_index != acc.winding_index() {
            return Err(RsiEvidenceError::WindingIndexMismatch {
                step: expected_step,
                expected: acc.winding_index(),
                actual: record.winding_index,
            });
        }

        let declared_acc_hash = parse_digest("accumulator_hash", &record.accumulator_hash)?;
        if declared_acc_hash != next_hash {
            return Err(RsiEvidenceError::AccumulatorHashMismatch {
                step: expected_step,
            });
        }

        acc.verify_state_transition(
            &prev_hash,
            &canonical_delta,
            &next_hash,
            record.winding_index,
            &step_metrics,
        )
        .map_err(|err| match err {
            AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                reason: describe_convergence_breach(&step_metrics, &effective_bounds),
            },
            _ => RsiEvidenceError::StateTransitionVerificationFailed {
                step: expected_step,
            },
        })?;
    }

    let declared_final_hash =
        parse_digest("final_accumulator_hash", &bundle.final_accumulator_hash)?;
    if declared_final_hash != acc.accumulator_hash() {
        return Err(RsiEvidenceError::FinalAccumulatorHashMismatch);
    }

    if bundle.nostr_event.kind != NOSTR_KIND_RSI_EVIDENCE {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }

    let content = bundle.nostr_event.parsed_content()?;
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing or empty nostr timestamp".to_string(),
        ));
    }

    match content.schema_version.as_deref() {
        Some(v) if v == bundle.schema_version => {}
        other => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "missing or invalid nostr schema_version: {other:?}"
            )));
        }
    }

    // Cross-layer equality checks between top-level bundle metadata and nostr_event.content
    if content.dim != bundle.dim {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.dim",
            expected: bundle.dim.to_string(),
            actual: content.dim.to_string(),
        });
    }
    if content.mode != bundle.mode {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.mode",
            expected: bundle.mode.clone(),
            actual: content.mode.clone(),
        });
    }
    if content.version != bundle.script_version {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.version",
            expected: bundle.script_version.clone(),
            actual: content.version.clone(),
        });
    }

    let declared_state_digest = content.state_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr state_digest".to_string())
    })?;
    let declared_state_digest = parse_digest("nostr_event.state_digest", declared_state_digest)?;
    let computed_state_digest = compute_nostr_state_digest(&content)?;
    if declared_state_digest != computed_state_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr state_digest mismatch".to_string(),
        ));
    }

    let declared_nostr_acc = content.accumulator_hash.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr accumulator_hash".to_string())
    })?;
    let declared_nostr_acc = parse_digest("nostr_event.accumulator_hash", declared_nostr_acc)?;
    if declared_nostr_acc != acc.accumulator_hash() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr accumulator_hash does not match final accumulator hash".to_string(),
        ));
    }

    let declared_bundle_digest = content.delta_bundle_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing nostr delta_bundle_digest".to_string(),
        )
    })?;
    let declared_bundle_digest =
        parse_digest("nostr_event.delta_bundle_digest", declared_bundle_digest)?;
    let computed_bundle_digest = hash_blake3(&concatenated_delta_digests);
    if declared_bundle_digest != computed_bundle_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr delta_bundle_digest mismatch".to_string(),
        ));
    }

    if let Some(committed_bounds) = bundle.convergence_bounds {
        let declared_policy_digest = content.policy_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr policy_digest".to_string())
        })?;
        let declared_policy_digest =
            parse_digest("nostr_event.policy_digest", declared_policy_digest)?;
        let computed_policy_digest = compute_policy_digest(&committed_bounds)?;
        if declared_policy_digest != computed_policy_digest {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "nostr policy_digest mismatch".to_string(),
            ));
        }
    }

    Ok((acc, computed_bundle_digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FIXED_POINT_SCALE;

    fn make_valid_bundle(losses_e6: &[i64], entropies_e6: &[i64]) -> RsiEvidenceBundle {
        let modulus = 1000u64;
        let mut acc = WindingAccumulatorState::try_new(
            modulus,
            losses_e6.len().max(1),
            ConvergenceBounds::try_new(u64::MAX, i64::MAX, 0, u64::MAX).unwrap(),
        )
        .unwrap();
        let mut records = Vec::new();
        let mut delta_digests = Vec::new();

        for (idx, (&loss_e6, &entropy_e6)) in losses_e6.iter().zip(entropies_e6.iter()).enumerate()
        {
            let step_index = (idx + 1) as u64;
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_500,
                entropy_e6,
                grad_norm_e6: 50_000,
                loss_delta_e6: None,
                loss_e6,
                metric_delta_hash: String::new(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: hash_blake3(format!("param-{step_index}").as_bytes()).to_hex(),
                purity_e6: 999_500,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION_V1.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 750_000,
                weight_norm_e6: None,
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            delta_digests.extend_from_slice(delta_digest.as_bytes());
            let prev_hash = acc.accumulator_hash();
            let next_hash = acc
                .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
                .unwrap();
            records.push(RsiStepDeltaRecord {
                accumulator_hash: next_hash.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev_hash.to_hex(),
                winding_index: acc.winding_index(),
            });
        }

        let final_hash = acc.accumulator_hash().to_hex();
        let delta_bundle_digest = hash_blake3(&delta_digests).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            bundle_header_digest: None,
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.0005,
            lambda_ratio: Some(0.95),
            mode: "sharp".to_string(),
            policy_digest: None,
            purity: 0.9995,
            s_measure: 0.001,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION_V1.to_string()),
            state_digest: None,
            timestamp: "2026-12-11T03:17:18.083219Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 0.75,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        RsiEvidenceBundle {
            convergence_bounds: None,
            dim: 16,
            final_accumulator_hash: final_hash,
            mode: "sharp".to_string(),
            n_samples: 8,
            nostr_event: RsiNostrEvent::structured(NOSTR_KIND_RSI_EVIDENCE, content),
            optimizer: "adam".to_string(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION_V1.to_string(),
            script_version: "RSI-v3.3".to_string(),
            seed: 42,
            steps: records,
        }
    }

    fn build_signed_v2_bundle(
        steps_metrics: &[(i64, i64, i64)],
        bundle_bounds: ConvergenceBounds,
        secret_key: &[u8; 32],
    ) -> RsiEvidenceBundle {
        let modulus = 1000;
        let permissive_bounds =
            ConvergenceBounds::try_new(u64::MAX, i64::MAX, 0, u64::MAX).unwrap();
        let mut acc = WindingAccumulatorState::try_new(
            modulus,
            steps_metrics.len().max(1),
            permissive_bounds,
        )
        .unwrap();
        let mut records = Vec::new();
        let mut concat_digests = Vec::new();
        let mut prev_loss_e6: Option<i64> = None;

        for (idx, &(weight_norm_e6, loss_e6, entropy_e6)) in steps_metrics.iter().enumerate() {
            let step_index = (idx + 1) as u64;
            let loss_delta_e6 = match prev_loss_e6 {
                Some(prev) => loss_e6 - prev,
                None => 0,
            };
            prev_loss_e6 = Some(loss_e6);
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_000,
                entropy_e6,
                grad_norm_e6: 1_000_000,
                loss_delta_e6: Some(loss_delta_e6),
                loss_e6,
                metric_delta_hash: String::new(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: hash_blake3(format!("param-{step_index}").as_bytes()).to_hex(),
                purity_e6: 999_000,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 800_000,
                weight_norm_e6: Some(weight_norm_e6),
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            concat_digests.extend_from_slice(delta_digest.as_bytes());

            let prev_hash = acc.accumulator_hash();
            let next_hash = acc
                .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
                .unwrap();

            records.push(RsiStepDeltaRecord {
                accumulator_hash: next_hash.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev_hash.to_hex(),
                winding_index: acc.winding_index(),
            });
        }

        let policy_digest = compute_policy_digest(&bundle_bounds).unwrap().to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(acc.accumulator_hash().to_hex()),
            bundle_header_digest: None,
            delta_bundle_digest: Some(hash_blake3(&concat_digests).to_hex()),
            dim: 16,
            effective_rank: 1.0,
            lambda_ratio: None,
            mode: "sharp".to_string(),
            policy_digest: Some(policy_digest),
            purity: 0.999,
            s_measure: 0.0001,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
            state_digest: None,
            timestamp: "2026-12-11T03:17:18.000000Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 0.8,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        let nostr_event =
            RsiNostrEvent::sign_nip01(&content, secret_key, 1_765_423_038, vec![]).unwrap();

        RsiEvidenceBundle {
            convergence_bounds: Some(bundle_bounds),
            dim: 16,
            final_accumulator_hash: acc.accumulator_hash().to_hex(),
            mode: "sharp".to_string(),
            n_samples: 8,
            nostr_event,
            optimizer: "adam".to_string(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            script_version: "RSI-v3.3".to_string(),
            seed: 42,
            steps: records,
        }
    }

    #[test]
    fn test_ed25519_and_hybrid_envelope_verification_and_fail_closed_trust_roots() {
        let bundle = make_valid_bundle(&[1_500_000, 1_000_000, 800_000], &[7_000, 2_000, 500]);
        let ed_key = SigningKey::from_bytes(&[7u8; 32]);
        let other_ed_key = SigningKey::from_bytes(&[9u8; 32]);
        let pqc_key = MlDsa65KeyPair::generate();
        let other_pqc_key = MlDsa65KeyPair::generate();

        let ed_env = SignedRsiEvidenceEnvelope::sign_ed25519(bundle.clone(), &ed_key).unwrap();
        let ed_roots = RsiTrustRoots::ed25519_only(vec![ed_key.verifying_key().to_bytes()]);
        assert!(ed_env
            .verify_against(&ed_roots, ConvergenceBounds::default())
            .is_ok());

        assert_eq!(
            ed_env.verify_against(&RsiTrustRoots::default(), ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );

        let wrong_ed_roots =
            RsiTrustRoots::ed25519_only(vec![other_ed_key.verifying_key().to_bytes()]);
        assert_eq!(
            ed_env.verify_against(&wrong_ed_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );

        let hybrid_env = SignedRsiEvidenceEnvelope::sign_hybrid(bundle, &pqc_key, &ed_key).unwrap();
        let hybrid_roots = RsiTrustRoots::hybrid(
            vec![pqc_key.public.clone()],
            vec![ed_key.verifying_key().to_bytes()],
        );
        assert!(hybrid_env
            .verify_against(&hybrid_roots, ConvergenceBounds::default())
            .is_ok());

        assert_eq!(
            hybrid_env.verify_against(&ed_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );
        let wrong_pqc_roots = RsiTrustRoots::hybrid(
            vec![other_pqc_key.public.clone()],
            vec![ed_key.verifying_key().to_bytes()],
        );
        assert_eq!(
            hybrid_env.verify_against(&wrong_pqc_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );
    }

    #[test]
    fn test_envelope_detects_top_level_and_nostr_tampering() {
        let bundle = make_valid_bundle(&[1_500_000, 1_000_000], &[7_000, 2_000]);
        let ed_key = SigningKey::from_bytes(&[11u8; 32]);
        let roots = RsiTrustRoots::ed25519_only(vec![ed_key.verifying_key().to_bytes()]);
        let env = SignedRsiEvidenceEnvelope::sign_ed25519(bundle, &ed_key).unwrap();

        let mut tampered_seed = env.clone();
        tampered_seed.bundle.seed = 999;
        assert_eq!(
            tampered_seed.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );

        let mut tampered_samples = env.clone();
        tampered_samples.bundle.n_samples = 64;
        assert_eq!(
            tampered_samples.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );

        let mut tampered_ts = env.clone();
        if let RsiNostrEventContent::Structured(ref mut c) = tampered_ts.bundle.nostr_event.content
        {
            c.timestamp = "2026-12-12T00:00:00.000000Z".to_string();
        }
        assert_eq!(
            tampered_ts.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(
                &tampered_ts.bundle,
                &ConvergenceBounds::default()
            ),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        let mut tampered_lr = env.clone();
        if let RsiNostrEventContent::Structured(ref mut c) = tampered_lr.bundle.nostr_event.content
        {
            c.lambda_ratio = Some(0.5);
        }
        assert_eq!(
            tampered_lr.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(
                &tampered_lr.bundle,
                &ConvergenceBounds::default()
            ),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }

    #[test]
    fn test_cross_layer_metadata_mismatch_rejected() {
        let mut bad_mode = make_valid_bundle(&[1_000_000, 900_000], &[5_000, 3_000]);
        bad_mode.mode = "explore".to_string();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&bad_mode, &ConvergenceBounds::default()),
            Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.mode",
                ..
            })
        ));

        let mut bad_dim = make_valid_bundle(&[1_000_000, 900_000], &[5_000, 3_000]);
        bad_dim.dim = 32;
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&bad_dim, &ConvergenceBounds::default()),
            Err(RsiEvidenceError::CrossLayerMismatch {
                field: "nostr_event.content.dim",
                ..
            })
        ));
    }

    #[test]
    fn test_verify_rsi_evidence_bundle_rejects_convergence_bounds_breach() {
        let diverging_loss = make_valid_bundle(&[1_000_000, 1_500_000], &[5_000, 4_000]);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&diverging_loss, &ConvergenceBounds::default()),
            Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
        ));

        let excessive_entropy = make_valid_bundle(
            &[1_000_000, 900_000],
            &[5_000, (101 * FIXED_POINT_SCALE) as i64],
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(
                &excessive_entropy,
                &ConvergenceBounds::default()
            ),
            Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
        ));
    }

    #[test]
    fn test_verify_with_policy_enforces_bounds_and_nip01_signatures() {
        let sk = [0x42u8; 32];
        let pk = hex::encode(
            SchnorrSigningKey::from_bytes(&sk)
                .unwrap()
                .verifying_key()
                .to_bytes(),
        );
        let other_sk = [0x77u8; 32];
        let other_pk = hex::encode(
            SchnorrSigningKey::from_bytes(&other_sk)
                .unwrap()
                .verifying_key()
                .to_bytes(),
        );

        let policy_ceiling =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 5 * FIXED_POINT_SCALE)
                .unwrap();
        let policy = RsiVerificationPolicy::new(vec![pk], policy_ceiling);

        let valid = build_signed_v2_bundle(
            &[
                (2 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000),
                (FIXED_POINT_SCALE as i64, 1_400_000, 900_000),
            ],
            policy_ceiling,
            &sk,
        );
        assert!(verify_rsi_evidence_bundle_with_policy(&valid, &policy).is_ok());

        // Empty allowlist fails closed
        assert!(matches!(
            verify_rsi_evidence_bundle(&valid, &[]),
            Err(RsiEvidenceError::UntrustedPublisher(_))
        ));

        // Weaker committed bounds than policy ceiling fails closed
        let weaker_bounds =
            ConvergenceBounds::try_new(20 * FIXED_POINT_SCALE, 100_000, 0, 5 * FIXED_POINT_SCALE)
                .unwrap();
        let weaker_bundle = build_signed_v2_bundle(
            &[(2 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000)],
            weaker_bounds,
            &sk,
        );
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&weaker_bundle, &policy),
            Err(RsiEvidenceError::PolicyCeilingExceeded)
        );

        // Out-of-bounds weight_norm_e6 fails
        let bad_weight = build_signed_v2_bundle(
            &[(11 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000)],
            policy_ceiling,
            &sk,
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bad_weight, &policy),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));

        // Untrusted pubkey fails
        let other_policy = RsiVerificationPolicy::new(vec![other_pk], policy_ceiling);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&valid, &other_policy),
            Err(RsiEvidenceError::UntrustedPublisher(_))
        ));
    }
}
