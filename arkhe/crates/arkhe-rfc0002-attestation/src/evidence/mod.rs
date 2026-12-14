//! Canonical attestation evidence records, RFC-0002 verification/integration objects,
//! and fail-closed Ed25519 / FIPS 204 ML-DSA-65 verification.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::canonical::{self, CborValue};
use crate::digest::ContentAddressed;
use crate::{CanonicalError, ContentHash};

/// Exact RFC-0002 Appendix B.1 Domain Separators (normative bytes).
pub const DOMAIN_INTENT: &[u8] = b"AKG:INTENT:v1\0";
pub const DOMAIN_INTENT_SIG: &[u8] = b"AKG:INTENT-SIG:v1\0";
pub const DOMAIN_VERIFY: &[u8] = b"AKG:VERIFY:v1\0";
pub const DOMAIN_VERIFY_SIG: &[u8] = b"AKG:VERIFY-SIG:v1\0";
pub const DOMAIN_ASSESS: &[u8] = b"AKG:ASSESS:v1\0";
pub const DOMAIN_ASSESS_SIG: &[u8] = b"AKG:ASSESS-SIG:v1\0";
pub const DOMAIN_BRANCH: &[u8] = b"AKG:BRANCH:v1\0";
pub const DOMAIN_BRANCH_SIG: &[u8] = b"AKG:BRANCH-SIG:v1\0";
pub const DOMAIN_ATTESTATION: &[u8] = b"AKG:ATTEST:v1\0";
pub const DOMAIN_ATTESTATION_SIG: &[u8] = b"AKG:ATTEST-SIG:v1\0";

/// Exact FIPS 204 ML-DSA-65 key and signature lengths.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Registered FIPS 204 context string for RFC-0002 ML-DSA-65 signatures (`Fips204Context::Rfc0002V1`).
pub const FIPS204_CTX_RFC0002_V1: &[u8] = b"arkhe-rfc0002-v1";

/// Structured warning code emitted when `ContextPolicy::LegacyAudit` accepts a pre-cutover
/// RFC-0002 ML-DSA-65 signature created with an empty (`&[]`) FIPS 204 context.
pub const RFC0002_LEGACY_EMPTY_CONTEXT_USED: &str = "RFC0002_LEGACY_EMPTY_CONTEXT_USED";

/// Sunset date for `legacy-fips204-context-audit` fallback verification.
pub const LEGACY_FIPS204_CONTEXT_SUNSET_DATE: &str = "2027-06-30";

/// Tracking ticket for removing `legacy-fips204-context-audit`.
pub const LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// Sunset deadline (UTC) for removing the optional `legacy-empty-ctx-verify` dual-verification window.
pub const LEGACY_EMPTY_CTX_SUNSET_UTC: &str = "2027-06-30T00:00:00Z";

#[cfg(feature = "legacy-empty-ctx-verify")]
static LEGACY_EMPTY_CTX_VERIFY_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Returns the number of legacy empty-context (`&[]`) RFC-0002 verifications accepted by this process.
#[cfg(feature = "legacy-empty-ctx-verify")]
pub fn legacy_empty_ctx_verify_count() -> u64 {
    LEGACY_EMPTY_CTX_VERIFY_HITS.load(std::sync::atomic::Ordering::Relaxed)
}

/// FIPS 204 context verification policy.
///
/// Defaults to [`ContextPolicy::Strict`], which requires `FIPS204_CTX_RFC0002_V1`
/// and rejects empty (`&[]`) or mismatched contexts fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContextPolicy {
    /// Strict mode (default): require the canonical registered FIPS 204 context.
    #[default]
    Strict,
    /// Opt-in legacy audit mode for verifying pre-cutover signatures created with `&[]`.
    /// Sunset date: `2027-06-30` (`ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    LegacyAudit,
}

/// Structured warning emitted when a legacy context fallback is used during audit verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyContextWarning {
    pub code: String,
    pub message: String,
    pub sunset_date: String,
    pub removal_ticket: String,
}

/// Result of policy-aware ML-DSA-65 signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub verified: bool,
    pub warnings: Vec<LegacyContextWarning>,
}

/// Exact Ed25519 key and signature lengths.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SECRET_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    CanonicalCbor(canonical::Error),
    MissingField(&'static str),
    InvalidFieldType(&'static str),
    UnknownField(String),
    InvalidRecordHash { expected: String, got: String },
    InvalidKeyLength { expected: usize, got: usize },
    InvalidSignatureLength { expected: usize, got: usize },
    InvalidCryptoMaterial(String),
    DuplicateSetMember,
    UnsupportedJsonType,
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCbor(e) => write!(f, "canonical CBOR error: {:?}", e),
            Self::MissingField(k) => write!(f, "missing required field: {}", k),
            Self::InvalidFieldType(k) => write!(f, "invalid type for field: {}", k),
            Self::UnknownField(k) => write!(f, "unknown field in canonical CBOR: {}", k),
            Self::InvalidRecordHash { expected, got } => {
                write!(
                    f,
                    "record_hash mismatch: expected {}, got {}",
                    expected, got
                )
            }
            Self::InvalidKeyLength { expected, got } => {
                write!(f, "invalid key length: expected {}, got {}", expected, got)
            }
            Self::InvalidSignatureLength { expected, got } => {
                write!(
                    f,
                    "invalid signature length: expected {}, got {}",
                    expected, got
                )
            }
            Self::InvalidCryptoMaterial(msg) => write!(f, "invalid crypto material: {}", msg),
            Self::DuplicateSetMember => write!(f, "duplicate member in semantic set"),
            Self::UnsupportedJsonType => write!(f, "unsupported JSON type (floats forbidden)"),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl std::error::Error for EvidenceError {}

impl From<canonical::Error> for EvidenceError {
    fn from(err: canonical::Error) -> Self {
        Self::CanonicalCbor(err)
    }
}

/// Computes a domain-separated BLAKE3-256 digest: `BLAKE3(domain || payload)`.
pub fn domain_blake3(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Constructs a domain-separated signature message: `sig_domain || digest`.
pub fn signature_message(sig_domain: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sig_domain.len() + 32);
    out.extend_from_slice(sig_domain);
    out.extend_from_slice(digest);
    out
}

/// Generates an Ed25519 keypair as `(public_key_bytes, secret_key_bytes)`.
pub fn generate_ed25519_keypair() -> ([u8; ED25519_PUBLIC_KEY_LEN], [u8; ED25519_SECRET_KEY_LEN]) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    (pk, sk.to_bytes())
}

/// Derives the 32-byte Ed25519 public key from a 32-byte secret key.
pub fn derive_ed25519_public_key(
    secret_key: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], EvidenceError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.verifying_key().to_bytes())
}

/// Signs `message` with a 32-byte Ed25519 secret key.
pub fn sign_ed25519(
    secret_key: &[u8],
    message: &[u8],
) -> Result<[u8; ED25519_SIGNATURE_LEN], EvidenceError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.sign(message).to_bytes())
}

/// Strictly verifies an Ed25519 signature against `public_key` and a mandatory external trust root.
/// `trusted_keys` MUST be non-empty and contain `public_key` (fail-closed).
pub fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if public_key.len() != ED25519_PUBLIC_KEY_LEN || signature.len() != ED25519_SIGNATURE_LEN {
        return false;
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return false;
    }
    let Ok(pk_arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ED25519_SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig).is_ok()
}

/// Strictly verifies an Ed25519 signature against a mandatory non-empty trust root (`trusted_keys`).
/// Fails closed (`false`) if `trusted_keys` is empty or does not contain `public_key`.
pub fn verify_ed25519_pinned(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if trusted_keys.is_empty() {
        return false;
    }
    verify_ed25519(public_key, message, signature, trusted_keys)
}

/// Generates a FIPS 204 ML-DSA-65 keypair as `(public_key_bytes, secret_key_bytes)`.
pub fn generate_mldsa65_keypair() -> Result<(Vec<u8>, Vec<u8>), EvidenceError> {
    let (pk, sk) =
        ml_dsa_65::try_keygen().map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
}

/// Assina `message` com uma chave secreta FIPS 204 ML-DSA-65 de 4032 bytes
/// sob o contexto normativo `FIPS204_CTX_RFC0002_V1` (`b"arkhe-rfc0002-v1"`).
///
/// Active signers always emit the registered non-empty context (never `&[]`).
pub fn sign_mldsa65(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: MLDSA65_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    let sig = sk
        .try_sign(message, FIPS204_CTX_RFC0002_V1)
        .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
    Ok(sig.to_vec())
}

/// Verifica estritamente uma assinatura FIPS 204 ML-DSA-65 (chave pública de 1952 bytes,
/// assinatura de 3309 bytes) sob o contexto normativo `FIPS204_CTX_RFC0002_V1` (`b"arkhe-rfc0002-v1"`).
/// `trusted_keys` deve ser não vazio e conter `public_key` (fail-closed).
pub fn verify_mldsa65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    let strict_verified = verify_mldsa65_with_policy(
        public_key,
        message,
        signature,
        trusted_keys,
        ContextPolicy::Strict,
    )
    .verified;

    #[cfg(not(feature = "legacy-empty-ctx-verify"))]
    {
        strict_verified
    }

    #[cfg(feature = "legacy-empty-ctx-verify")]
    {
        if strict_verified {
            return true;
        }
        if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
            return false;
        }
        if trusted_keys.is_empty()
            || !trusted_keys
                .iter()
                .any(|k| constant_time_eq(k.as_slice(), public_key))
        {
            return false;
        }
        let Ok(pk_arr): Result<[u8; MLDSA65_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; MLDSA65_SIGNATURE_LEN], _> = signature.try_into() else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        if pk.verify(message, &sig_arr, &[]) {
            let hits =
                LEGACY_EMPTY_CTX_VERIFY_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!(
                "[DEPRECATION] arkhe-rfc0002-attestation: legacy empty FIPS 204 context accepted (hits={hits}, sunset={LEGACY_EMPTY_CTX_SUNSET_UTC})"
            );
            return true;
        }
        false
    }
}

/// Verifies a FIPS 204 ML-DSA-65 signature under an explicit [`ContextPolicy`].
///
/// Under [`ContextPolicy::Strict`], only `FIPS204_CTX_RFC0002_V1` is accepted.
/// Under `ContextPolicy::LegacyAudit` (requires Cargo feature `legacy-fips204-context-audit`),
/// if canonical context verification fails, a fallback check against `&[]` is attempted and,
/// when valid, emits a [`RFC0002_LEGACY_EMPTY_CONTEXT_USED`] warning.
pub fn verify_mldsa65_with_policy(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
    policy: ContextPolicy,
) -> VerificationOutcome {
    let rejected = VerificationOutcome {
        verified: false,
        warnings: Vec::new(),
    };
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
        return rejected;
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return rejected;
    }
    let Ok(pk_arr): Result<[u8; MLDSA65_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
        return rejected;
    };
    let Ok(sig_arr): Result<[u8; MLDSA65_SIGNATURE_LEN], _> = signature.try_into() else {
        return rejected;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return rejected;
    };
    if pk.verify(message, &sig_arr, FIPS204_CTX_RFC0002_V1) {
        return VerificationOutcome {
            verified: true,
            warnings: Vec::new(),
        };
    }

    #[cfg(feature = "legacy-fips204-context-audit")]
    if matches!(policy, ContextPolicy::LegacyAudit) && pk.verify(message, &sig_arr, &[]) {
        return VerificationOutcome {
            verified: true,
            warnings: vec![LegacyContextWarning {
                code: RFC0002_LEGACY_EMPTY_CONTEXT_USED.to_string(),
                message: "Verified pre-cutover RFC-0002 ML-DSA-65 signature using legacy empty FIPS 204 context (&[]); expected arkhe-rfc0002-v1.".to_string(),
                sunset_date: LEGACY_FIPS204_CONTEXT_SUNSET_DATE.to_string(),
                removal_ticket: LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET.to_string(),
            }],
        };
    }

    let _ = policy;
    rejected
}

/// Strictly verifies a FIPS 204 ML-DSA-65 signature against a mandatory non-empty trust root (`trusted_keys`).
/// Fails closed (`false`) if `trusted_keys` is empty or does not contain `public_key`.
pub fn verify_mldsa65_pinned(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if trusted_keys.is_empty() {
        return false;
    }
    verify_mldsa65(public_key, message, signature, trusted_keys)
}

/// Canonical Attestation Record shared across Rust and Python (`packages/arkhe-attestation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub name: String,
    pub item_count: u64,
    pub falsifier_count: u64,
    pub status: String,
    pub artifact_hash: String,
    pub tree_commit: String,
    pub counterexamples_executed: u64,
    pub counterexamples_survived: u64,
    pub counterexamples_equivalent: u64,
    pub record_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_signature: Option<Vec<u8>>,
}

impl AttestationRecord {
    /// Converts the unsigned payload (excluding `record_hash`) to a canonical `CborValue::Map`.
    pub fn to_unsigned_cbor_value(&self) -> CborValue {
        let mut map = BTreeMap::new();
        map.insert(
            CborValue::Text("name".into()),
            CborValue::Text(self.name.clone()),
        );
        map.insert(
            CborValue::Text("item_count".into()),
            CborValue::Unsigned(self.item_count),
        );
        map.insert(
            CborValue::Text("falsifier_count".into()),
            CborValue::Unsigned(self.falsifier_count),
        );
        map.insert(
            CborValue::Text("status".into()),
            CborValue::Text(self.status.clone()),
        );
        map.insert(
            CborValue::Text("artifact_hash".into()),
            CborValue::Text(self.artifact_hash.clone()),
        );
        map.insert(
            CborValue::Text("tree_commit".into()),
            CborValue::Text(self.tree_commit.clone()),
        );
        map.insert(
            CborValue::Text("counterexamples_executed".into()),
            CborValue::Unsigned(self.counterexamples_executed),
        );
        map.insert(
            CborValue::Text("counterexamples_survived".into()),
            CborValue::Unsigned(self.counterexamples_survived),
        );
        map.insert(
            CborValue::Text("counterexamples_equivalent".into()),
            CborValue::Unsigned(self.counterexamples_equivalent),
        );
        CborValue::Map(map)
    }

    /// Encodes the full record (omitting optional fields when `None` per AKG-CBOR-v1) to RFC 8949 canonical CBOR.
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let CborValue::Map(mut map) = self.to_unsigned_cbor_value() else {
            unreachable!("to_unsigned_cbor_value always returns a Map");
        };
        if let Some(ref rh) = self.record_hash {
            map.insert(
                CborValue::Text("record_hash".into()),
                CborValue::Text(rh.clone()),
            );
        }
        if let Some(ref alg) = self.signature_algorithm {
            map.insert(
                CborValue::Text("signature_algorithm".into()),
                CborValue::Text(alg.clone()),
            );
        }
        if let Some(ref pk) = self.signer_public_key {
            map.insert(
                CborValue::Text("signer_public_key".into()),
                CborValue::Bytes(pk.clone()),
            );
        }
        if let Some(ref sig) = self.signature {
            map.insert(
                CborValue::Text("signature".into()),
                CborValue::Bytes(sig.clone()),
            );
        }
        if let Some(ref pk) = self.ed25519_public_key {
            map.insert(
                CborValue::Text("ed25519_public_key".into()),
                CborValue::Bytes(pk.clone()),
            );
        }
        if let Some(ref sig) = self.ed25519_signature {
            map.insert(
                CborValue::Text("ed25519_signature".into()),
                CborValue::Bytes(sig.clone()),
            );
        }
        if let Some(ref pk) = self.mldsa65_public_key {
            map.insert(
                CborValue::Text("mldsa65_public_key".into()),
                CborValue::Bytes(pk.clone()),
            );
        }
        if let Some(ref sig) = self.mldsa65_signature {
            map.insert(
                CborValue::Text("mldsa65_signature".into()),
                CborValue::Bytes(sig.clone()),
            );
        }
        canonical::encode(&CborValue::Map(map))
            .expect("AttestationRecord contains only valid Text, Bytes, and Unsigned CBOR values")
    }

    /// Encodes the unsigned payload (always excluding `record_hash`) to RFC 8949 canonical CBOR.
    pub fn to_unsigned_canonical_cbor(&self) -> Vec<u8> {
        canonical::encode(&self.to_unsigned_cbor_value())
            .expect("AttestationRecord contains only valid Text and Unsigned CBOR values")
    }

    /// Computes the domain-separated BLAKE3-256 digest of the unsigned canonical CBOR payload.
    pub fn compute_digest(&self) -> [u8; 32] {
        let payload = self.to_unsigned_canonical_cbor();
        domain_blake3(DOMAIN_ATTESTATION, &payload)
    }

    /// Computes the domain-separated signature message for signing/verifying this attestation.
    pub fn signing_message(&self) -> Vec<u8> {
        signature_message(DOMAIN_ATTESTATION_SIG, &self.compute_digest())
    }

    /// Strictly decodes an `AttestationRecord` from RFC 8949 canonical CBOR bytes,
    /// validating strict schema membership and confirming `record_hash == compute_digest()` when present.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let val = canonical::decode(bytes)?;
        let CborValue::Map(map) = val else {
            return Err(EvidenceError::InvalidFieldType("root"));
        };

        const ALLOWED_KEYS: &[&str] = &[
            "name",
            "item_count",
            "falsifier_count",
            "status",
            "artifact_hash",
            "tree_commit",
            "counterexamples_executed",
            "counterexamples_survived",
            "counterexamples_equivalent",
            "record_hash",
            "signature_algorithm",
            "signer_public_key",
            "signature",
            "ed25519_public_key",
            "ed25519_signature",
            "mldsa65_public_key",
            "mldsa65_signature",
        ];
        for key in map.keys() {
            match key {
                CborValue::Text(k) if ALLOWED_KEYS.contains(&k.as_str()) => {}
                CborValue::Text(k) => return Err(EvidenceError::UnknownField(k.clone())),
                _ => return Err(EvidenceError::InvalidFieldType("map_key")),
            }
        }

        let get_text = |key: &'static str| -> Result<String, EvidenceError> {
            match map.get(&CborValue::Text(key.into())) {
                Some(CborValue::Text(s)) => Ok(s.clone()),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Err(EvidenceError::MissingField(key)),
            }
        };
        let get_u64 = |key: &'static str| -> Result<u64, EvidenceError> {
            match map.get(&CborValue::Text(key.into())) {
                Some(CborValue::Unsigned(u)) => Ok(*u),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Err(EvidenceError::MissingField(key)),
            }
        };
        let get_opt_text = |key: &'static str| -> Result<Option<String>, EvidenceError> {
            match map.get(&CborValue::Text(key.into())) {
                Some(CborValue::Text(s)) => Ok(Some(s.clone())),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Ok(None),
            }
        };
        let get_opt_bytes = |key: &'static str| -> Result<Option<Vec<u8>>, EvidenceError> {
            match map.get(&CborValue::Text(key.into())) {
                Some(CborValue::Bytes(b)) => Ok(Some(b.clone())),
                Some(_) => Err(EvidenceError::InvalidFieldType(key)),
                None => Ok(None),
            }
        };

        let rec = Self {
            name: get_text("name")?,
            item_count: get_u64("item_count")?,
            falsifier_count: get_u64("falsifier_count")?,
            status: get_text("status")?,
            artifact_hash: get_text("artifact_hash")?,
            tree_commit: get_text("tree_commit")?,
            counterexamples_executed: get_u64("counterexamples_executed")?,
            counterexamples_survived: get_u64("counterexamples_survived")?,
            counterexamples_equivalent: get_u64("counterexamples_equivalent")?,
            record_hash: get_opt_text("record_hash")?,
            signature_algorithm: get_opt_text("signature_algorithm")?,
            signer_public_key: get_opt_bytes("signer_public_key")?,
            signature: get_opt_bytes("signature")?,
            ed25519_public_key: get_opt_bytes("ed25519_public_key")?,
            ed25519_signature: get_opt_bytes("ed25519_signature")?,
            mldsa65_public_key: get_opt_bytes("mldsa65_public_key")?,
            mldsa65_signature: get_opt_bytes("mldsa65_signature")?,
        };

        if let Some(ref rh) = rec.record_hash {
            let expected = hex::encode(rec.compute_digest());
            if !constant_time_eq(rh.as_bytes(), expected.as_bytes()) {
                return Err(EvidenceError::InvalidRecordHash {
                    expected,
                    got: rh.clone(),
                });
            }
        }

        Ok(rec)
    }
}

impl ContentAddressed for AttestationRecord {
    fn content_domain(&self) -> &'static [u8] {
        DOMAIN_ATTESTATION
    }

    fn content_digest(&self) -> Result<ContentHash, CanonicalError> {
        let payload = canonical::encode(&self.to_unsigned_cbor_value())?;
        Ok(ContentHash(domain_blake3(DOMAIN_ATTESTATION, &payload)))
    }
}

/// Converts a `serde_json::Value` to a `CborValue` under AKG-CBOR-v1 rules (no floats; null omitted if caller strips).
pub fn json_to_cbor_value(val: &serde_json::Value) -> Result<CborValue, EvidenceError> {
    match val {
        serde_json::Value::Null => Ok(CborValue::Null),
        serde_json::Value::Bool(b) => Ok(CborValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(CborValue::Unsigned(u))
            } else if let Some(i) = n.as_i64() {
                Ok(CborValue::Negative(i))
            } else {
                Err(EvidenceError::UnsupportedJsonType)
            }
        }
        serde_json::Value::String(s) => Ok(CborValue::Text(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_cbor_value(item)?);
            }
            Ok(CborValue::Array(out))
        }
        serde_json::Value::Object(obj) => {
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                // AKG-CBOR-v1 rule 7: optional fields omitted, never null
                if v.is_null() {
                    continue;
                }
                map.insert(CborValue::Text(k.clone()), json_to_cbor_value(v)?);
            }
            Ok(CborValue::Map(map))
        }
    }
}

/// Canonically sorts a list of `CborValue` items by `CanonicalCBOR(item)` bytewise (RFC-0002 B.0.1 rule 11),
/// rejecting duplicate members if `reject_duplicates` is true.
pub fn canonical_sort_items(
    items: &[CborValue],
    reject_duplicates: bool,
) -> Result<Vec<CborValue>, EvidenceError> {
    let mut encoded: Vec<(Vec<u8>, CborValue)> = Vec::with_capacity(items.len());
    for item in items {
        encoded.push((canonical::encode(item)?, item.clone()));
    }
    encoded.sort_by(|a, b| a.0.cmp(&b.0));

    if reject_duplicates {
        for pair in encoded.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(EvidenceError::DuplicateSetMember);
            }
        }
    }
    Ok(encoded.into_iter().map(|(_, v)| v).collect())
}

/// Canonicalized RFC-0002 object: `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub type CanonicalizedRfc0002Object = (Vec<u8>, [u8; 32], Vec<u8>);

/// Canonicalizes a JSON representation of an RFC-0002 object (VerificationRecord, IntegrationAssessment,
/// or BranchIntegrationState), excluding signature/root-digest fields, sorting semantic sets and findings
/// by `CanonicalCBOR(item)`, and returning `(canonical_cbor_bytes, blake3_digest, signature_message)`.
pub fn canonicalize_rfc0002_object(
    object_type: &str,
    unsigned_json: &serde_json::Value,
) -> Result<CanonicalizedRfc0002Object, EvidenceError> {
    let (domain, sig_domain) = match object_type {
        "Intent" => (DOMAIN_INTENT, DOMAIN_INTENT_SIG),
        "VerificationRecord" => (DOMAIN_VERIFY, DOMAIN_VERIFY_SIG),
        "IntegrationAssessment" => (DOMAIN_ASSESS, DOMAIN_ASSESS_SIG),
        "BranchIntegrationState" => (DOMAIN_BRANCH, DOMAIN_BRANCH_SIG),
        _ => return Err(EvidenceError::InvalidFieldType("object_type")),
    };

    let mut cbor = json_to_cbor_value(unsigned_json)?;
    if let CborValue::Map(ref mut map) = cbor {
        // Strip signature and self-digest fields per RFC-0002 §10 / B.0.1 rule 19
        map.remove(&CborValue::Text("signature".into()));
        map.remove(&CborValue::Text("signature_hex".into()));
        map.remove(&CborValue::Text("verifier_pubkey_hex".into()));
        map.remove(&CborValue::Text("record_digest".into()));
        map.remove(&CborValue::Text("assessment_digest".into()));
        map.remove(&CborValue::Text("state_digest".into()));

        // Canonical sort of `findings` / `interference_findings`
        for key in ["findings", "interference_findings"] {
            if let Some(CborValue::Array(items)) = map.get(&CborValue::Text(key.into())).cloned() {
                let sorted = canonical_sort_items(&items, false)?;
                map.insert(CborValue::Text(key.into()), CborValue::Array(sorted));
            }
        }

        // Canonical sort + duplicate rejection for semantic sets
        for key in [
            "claim_refs",
            "frontier",
            "incomparable_intents",
            "ordering_edges",
        ] {
            if let Some(CborValue::Array(items)) = map.get(&CborValue::Text(key.into())).cloned() {
                let sorted = canonical_sort_items(&items, true)?;
                map.insert(CborValue::Text(key.into()), CborValue::Array(sorted));
            }
        }
    }

    let cbor_bytes = canonical::encode(&cbor)?;
    // Round-trip verify strict canonical decoding
    canonical::decode(&cbor_bytes)?;
    let digest = domain_blake3(domain, &cbor_bytes);
    let sig_msg = signature_message(sig_domain, &digest);
    Ok((cbor_bytes, digest, sig_msg))
}

/// Avalia deterministicamente um caso de conformidade RFC-0002 Apêndice B.1 (C01..C21)
/// verificando assinaturas Ed25519 estritamente contra o conjunto explícito `trusted_keys`.
pub fn evaluate_rfc0002_conformance(
    case_input: &serde_json::Value,
    trusted_keys: &[Vec<u8>],
) -> Result<String, EvidenceError> {
    let mut store = TrustStore::new();
    for key in trusted_keys {
        if let Ok(arr) = <[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(key.as_slice()) {
            store.add_ed25519_key(arr);
        }
    }
    EvidenceVerifier::new(store).evaluate_rfc0002_conformance(case_input)
}

/// Armazenamento explícito de chaves confiáveis (Ed25519 e ML-DSA-65).
///
/// Opera em modo fail-closed: um `TrustStore` vazio rejeita toda assinatura e
/// nunca aceita chaves autoconfiáveis embutidas no payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
    ed25519_keys: BTreeSet<[u8; ED25519_PUBLIC_KEY_LEN]>,
    mldsa65_keys: BTreeSet<Vec<u8>>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_ed25519_keys<I>(keys: I) -> Self
    where
        I: IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>,
    {
        Self {
            ed25519_keys: keys.into_iter().collect(),
            mldsa65_keys: BTreeSet::new(),
        }
    }

    pub fn add_ed25519_key(&mut self, key: [u8; ED25519_PUBLIC_KEY_LEN]) {
        self.ed25519_keys.insert(key);
    }

    pub fn add_ed25519_hex(&mut self, key_hex: &str) -> Result<(), EvidenceError> {
        let bytes = hex::decode(key_hex)
            .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
        let arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| EvidenceError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        self.ed25519_keys.insert(arr);
        Ok(())
    }

    pub fn add_mldsa65_key(&mut self, key: Vec<u8>) -> Result<(), EvidenceError> {
        if key.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(EvidenceError::InvalidKeyLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                got: key.len(),
            });
        }
        self.mldsa65_keys.insert(key);
        Ok(())
    }

    pub fn contains_ed25519(&self, public_key: &[u8]) -> bool {
        let Ok(arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
            return false;
        };
        self.ed25519_keys.contains(&arr)
    }

    pub fn contains_mldsa65(&self, public_key: &[u8]) -> bool {
        self.mldsa65_keys.contains(public_key)
    }

    pub fn is_empty(&self) -> bool {
        self.ed25519_keys.is_empty() && self.mldsa65_keys.is_empty()
    }

    pub fn verify_ed25519(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !self.contains_ed25519(public_key) {
            return false;
        }
        verify_ed25519(public_key, message, signature, &[public_key.to_vec()])
    }

    pub fn verify_mldsa65(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !self.contains_mldsa65(public_key) {
            return false;
        }
        verify_mldsa65(public_key, message, signature, &[public_key.to_vec()])
    }

    pub fn verify_mldsa65_with_policy(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        policy: ContextPolicy,
    ) -> VerificationOutcome {
        if !self.contains_mldsa65(public_key) {
            return VerificationOutcome {
                verified: false,
                warnings: Vec::new(),
            };
        }
        verify_mldsa65_with_policy(
            public_key,
            message,
            signature,
            &[public_key.to_vec()],
            policy,
        )
    }
}

/// Registro de verificação assinado validado contra um [`TrustStore`] explícito.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRfc0002Record {
    pub verifier_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    pub digest: [u8; 32],
    pub result: Option<String>,
}

/// Verificador tipado de evidências RFC-0002 vinculado a um [`TrustStore`] explícito.
///
/// Rejeita chaves não presentes no `TrustStore` e registros sem assinatura criptográfica.
#[derive(Debug, Clone)]
pub struct EvidenceVerifier {
    trust_store: TrustStore,
}

impl EvidenceVerifier {
    pub fn new(trust_store: TrustStore) -> Self {
        Self { trust_store }
    }

    pub fn trust_store(&self) -> &TrustStore {
        &self.trust_store
    }

    /// Valida assinatura Ed25519 e confiança da chave para um `VerificationRecord` RFC-0002.
    /// Rejeita registros sem `signature_hex` ou `verifier_pubkey_hex` e chaves fora do `TrustStore`.
    pub fn verify_rfc0002_record(
        &self,
        vr: &serde_json::Value,
    ) -> Result<VerifiedRfc0002Record, EvidenceError> {
        let sig_hex = vr
            .get("signature_hex")
            .and_then(|v| v.as_str())
            .ok_or(EvidenceError::MissingField("signature_hex"))?;
        let pk_hex = vr
            .get("verifier_pubkey_hex")
            .and_then(|v| v.as_str())
            .ok_or(EvidenceError::MissingField("verifier_pubkey_hex"))?;

        let sig = hex::decode(sig_hex)
            .map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;
        let pk =
            hex::decode(pk_hex).map_err(|e| EvidenceError::InvalidCryptoMaterial(e.to_string()))?;

        let pk_arr: [u8; ED25519_PUBLIC_KEY_LEN] =
            pk.try_into()
                .map_err(|v: Vec<u8>| EvidenceError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    got: v.len(),
                })?;
        if sig.len() != ED25519_SIGNATURE_LEN {
            return Err(EvidenceError::InvalidSignatureLength {
                expected: ED25519_SIGNATURE_LEN,
                got: sig.len(),
            });
        }

        let (_, digest, sig_msg) = canonicalize_rfc0002_object("VerificationRecord", vr)?;
        if !self.trust_store.verify_ed25519(&pk_arr, &sig_msg, &sig) {
            return Err(EvidenceError::InvalidCryptoMaterial(
                "untrusted verifier key or invalid Ed25519 signature".into(),
            ));
        }

        Ok(VerifiedRfc0002Record {
            verifier_public_key: pk_arr,
            digest,
            result: vr
                .get("result")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
        })
    }

    /// Avalia um caso de conformidade RFC-0002 Appendix B.1 (C01..C21) de forma determinística
    /// usando o [`TrustStore`] explícito, rejeitando chaves não confiáveis e registros sem assinatura.
    pub fn evaluate_rfc0002_conformance(
        &self,
        case_input: &serde_json::Value,
    ) -> Result<String, EvidenceError> {
        // 1. Verificação criptográfica obrigatória do VerificationRecord primário contra o TrustStore
        if let Some(vr) = case_input.get("verification_record") {
            match self.verify_rfc0002_record(vr) {
                Ok(_) => {}
                Err(
                    EvidenceError::MissingField("signature_hex")
                    | EvidenceError::MissingField("verifier_pubkey_hex")
                    | EvidenceError::InvalidKeyLength { .. }
                    | EvidenceError::InvalidSignatureLength { .. }
                    | EvidenceError::InvalidCryptoMaterial(_),
                ) => return Ok("SIGNATURE_INVALID".into()),
                Err(e) => return Err(e),
            }

            // C03: intent_digest mismatch against target intent
            if let (Some(vr_intent), Some(target_intent)) = (
                vr.get("intent_digest").and_then(|v| v.as_str()),
                case_input
                    .get("target_intent_digest")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_intent != target_intent {
                    return Ok("EVIDENCE_INVALID".into());
                }
            }

            // C04: author == verifier principal -> REJECTED
            if let (Some(author), Some(verifier)) = (
                case_input.get("author_principal").and_then(|v| v.as_str()),
                vr.get("verifier_principal").and_then(|v| v.as_str()),
            ) {
                if author == verifier {
                    return Ok("REJECTED".into());
                }
            }

            // C05: environment materially different -> RECORD_INSUFFICIENT
            if let (Some(vr_env), Some(req_env)) = (
                vr.get("environment").and_then(|v| v.as_str()),
                case_input
                    .get("required_environment")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_env != req_env {
                    return Ok("RECORD_INSUFFICIENT".into());
                }
            }

            // C06 / C07: freshness policy check (deterministic, no wall clock)
            if let (Some(issued_at), Some(min_issued_at)) = (
                vr.get("issued_at").and_then(|v| v.as_u64()),
                case_input
                    .get("freshness_min_issued_at")
                    .and_then(|v| v.as_u64()),
            ) {
                if issued_at < min_issued_at {
                    return Ok("RECORD_INSUFFICIENT".into());
                }
                if case_input
                    .get("expect_sufficiency_check")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    return Ok("EVIDENCE_SUFFICIENT".into());
                }
            }

            // C17: frontier changed -> prior eligibility not inherited
            if let (Some(vr_frontier), Some(current_frontier)) = (
                vr.get("base_frontier_digest").and_then(|v| v.as_str()),
                case_input
                    .get("current_frontier_digest")
                    .and_then(|v| v.as_str()),
            ) {
                if vr_frontier != current_frontier {
                    return Ok("NEEDS_TARGETED_REVERIFICATION".into());
                }
            }

            // If only a standalone valid VerificationRecord check (C01)
            if case_input.get("composition").is_none()
                && case_input.get("ancestors").is_none()
                && case_input.get("evidence_items").is_none()
            {
                return Ok("VALID".into());
            }
        }

        // 2. Multiple maximal common ancestors (C14)
        if let Some(ancestors) = case_input.get("ancestors").and_then(|v| v.as_array()) {
            if ancestors.len() > 1 {
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }
        }

        // 3. Multiple competing evidence items (C20 / C21) — assinatura obrigatória contra TrustStore
        if let Some(items) = case_input.get("evidence_items").and_then(|v| v.as_array()) {
            let mut has_valid_certified = false;
            let mut has_valid_falsified = false;
            for item in items {
                let Ok(verified) = self.verify_rfc0002_record(item) else {
                    // Itens sem assinatura, com chave fora do TrustStore ou assinatura inválida são descartados (fail-closed).
                    continue;
                };
                match verified.result.as_deref() {
                    Some("CERTIFIED") => has_valid_certified = true,
                    Some("FALSIFIED") => has_valid_falsified = true,
                    _ => {}
                }
            }
            if has_valid_certified && has_valid_falsified {
                return Ok("DISPUTED".into());
            }
            if has_valid_certified {
                return Ok("ELIGIBLE".into());
            }
            if has_valid_falsified {
                return Ok("REJECTED".into());
            }
            return Ok("NEEDS_VERIFICATION".into());
        }

        // 4. Composition & Footprint evaluation (C08..C13, C15..C16, C18..C19)
        if let Some(comp) = case_input.get("composition") {
            let mode = comp
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("production");
            let evidence_kind = comp
                .get("evidence_kind")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let evidence_tier = comp
                .get("evidence_tier")
                .and_then(|v| v.as_str())
                .unwrap_or("standard");

            // C16: bootstrap evidence in production -> REJECTED
            if mode == "production" && evidence_tier == "bootstrap" {
                return Ok("REJECTED".into());
            }

            // C09: footprint PARTIAL -> INCONCLUSIVE
            if let Some(fp) = comp.get("footprint_completeness").and_then(|v| v.as_str()) {
                match fp {
                    "PARTIAL" => return Ok("INCONCLUSIVE".into()),
                    "DECLARED_BY_AUTHOR" if mode == "production" => {
                        return Ok("INCONCLUSIVE".into());
                    }
                    "COMPLETE" | "CONSERVATIVE"
                        if comp.get("disjoint_footprint").and_then(|v| v.as_bool())
                            == Some(true) =>
                    {
                        return Ok("COMPOSITION_PASS".into());
                    }
                    _ => {}
                }
            }

            // C11: observed disagreement -> BLOCKING
            if evidence_kind == "OBSERVED_PAIRWISE_DISAGREEMENT" {
                return Ok("BLOCKING".into());
            }

            // C10 / C15: observed agreement
            if evidence_kind == "OBSERVED_PAIRWISE_AGREEMENT" {
                if mode == "bootstrap" {
                    return Ok("POC_ELIGIBLE".into());
                }
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }

            // C12: semantic commutation certificate
            if evidence_kind == "SEMANTIC_COMMUTATION" {
                return Ok("COMPOSITION_PASS".into());
            }

            // C13: explicit ordering
            if evidence_kind == "EXPLICIT_ORDERING" {
                return Ok("EXPLICIT_ORDER_ONLY".into());
            }

            // C18 / C19: higher-order closure pair coverage
            if let (Some(pairs), Some(covered)) = (
                comp.get("incomparable_pairs").and_then(|v| v.as_array()),
                comp.get("covered_pairs").and_then(|v| v.as_array()),
            ) {
                let covered_set: BTreeSet<String> = covered
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                let all_covered = pairs
                    .iter()
                    .filter_map(|v| v.as_str())
                    .all(|p| covered_set.contains(p));
                if all_covered {
                    return Ok("COMPOSITION_PASS".into());
                }
                return Ok("NEEDS_EXPLICIT_ORDER".into());
            }
        }

        Ok("INCONCLUSIVE".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_record_canonical_cbor_roundtrip_and_signing() {
        let mut rec = AttestationRecord {
            name: "verifier-v1".into(),
            item_count: 5,
            falsifier_count: 5,
            status: "verified".into(),
            artifact_hash: "deadbeef".into(),
            tree_commit: "abc123".into(),
            counterexamples_executed: 12,
            counterexamples_survived: 0,
            counterexamples_equivalent: 0,
            record_hash: None,
            signature_algorithm: None,
            signer_public_key: None,
            signature: None,
            ed25519_public_key: None,
            ed25519_signature: None,
            mldsa65_public_key: None,
            mldsa65_signature: None,
        };

        let cbor = rec.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(rec, decoded);

        // Ed25519 sign + verify
        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let (other_ed_pk, _) = generate_ed25519_keypair();
        let msg = rec.signing_message();
        let ed_sig = sign_ed25519(&ed_sk, &msg).unwrap();
        assert!(verify_ed25519(&ed_pk, &msg, &ed_sig, &[ed_pk.to_vec()]));
        assert!(!verify_ed25519(&ed_pk, &msg, &ed_sig, &[]));
        assert!(!verify_ed25519(
            &ed_pk,
            &msg,
            &ed_sig,
            &[other_ed_pk.to_vec()]
        ));

        // FIPS 204 ML-DSA-65 sign + verify
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let (other_pq_pk, _) = generate_mldsa65_keypair().unwrap();
        assert_eq!(pq_pk.len(), MLDSA65_PUBLIC_KEY_LEN);
        let pq_sig = sign_mldsa65(&pq_sk, &msg).unwrap();
        assert_eq!(pq_sig.len(), MLDSA65_SIGNATURE_LEN);
        assert!(verify_mldsa65(
            &pq_pk,
            &msg,
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65(
            &pq_pk,
            b"forged",
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65(&pq_pk, &msg, &pq_sig, &[]));
        assert!(!verify_mldsa65(
            &pq_pk,
            &msg,
            &pq_sig,
            std::slice::from_ref(&other_pq_pk)
        ));

        // Signed record with valid record_hash roundtrips cleanly in canonical CBOR
        rec.record_hash = Some(hex::encode(rec.compute_digest()));
        rec.signature_algorithm = Some("ml-dsa-65".into());
        rec.signer_public_key = Some(pq_pk.clone());
        rec.signature = Some(pq_sig.clone());
        let signed_cbor = rec.to_canonical_cbor();
        let decoded_signed = AttestationRecord::from_canonical_cbor(&signed_cbor).unwrap();
        assert_eq!(rec, decoded_signed);
        assert_eq!(decoded_signed.compute_digest(), rec.compute_digest());

        // Tampered record_hash in canonical CBOR is rejected immediately
        let mut tampered_hash = rec.clone();
        tampered_hash.record_hash = Some("0".repeat(64));
        let bad_cbor = tampered_hash.to_canonical_cbor();
        let err = AttestationRecord::from_canonical_cbor(&bad_cbor).unwrap_err();
        assert!(matches!(err, EvidenceError::InvalidRecordHash { .. }));

        // Tampered payload field with original record_hash is rejected immediately
        let mut tampered_payload = rec.clone();
        tampered_payload.counterexamples_executed += 1;
        let bad_payload_cbor = tampered_payload.to_canonical_cbor();
        let err2 = AttestationRecord::from_canonical_cbor(&bad_payload_cbor).unwrap_err();
        assert!(matches!(err2, EvidenceError::InvalidRecordHash { .. }));
    }

    #[test]
    fn verify_pinned_enforces_mandatory_non_empty_trust_root() {
        let msg = b"pinned-trust-root-message";

        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let (other_ed_pk, _) = generate_ed25519_keypair();
        let ed_sig = sign_ed25519(&ed_sk, msg).unwrap();
        assert!(verify_ed25519_pinned(
            &ed_pk,
            msg,
            &ed_sig,
            &[ed_pk.to_vec()]
        ));
        assert!(!verify_ed25519_pinned(&ed_pk, msg, &ed_sig, &[]));
        assert!(!verify_ed25519_pinned(
            &ed_pk,
            msg,
            &ed_sig,
            &[other_ed_pk.to_vec()]
        ));

        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let (other_pq_pk, _) = generate_mldsa65_keypair().unwrap();
        let pq_sig = sign_mldsa65(&pq_sk, msg).unwrap();
        assert!(verify_mldsa65_pinned(
            &pq_pk,
            msg,
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
        assert!(!verify_mldsa65_pinned(&pq_pk, msg, &pq_sig, &[]));
        assert!(!verify_mldsa65_pinned(
            &pq_pk,
            msg,
            &pq_sig,
            std::slice::from_ref(&other_pq_pk)
        ));
    }

    #[test]
    fn inv_arkhe_13_evidence_maintains_stable_identity_while_sufficiency_is_contextual() {
        use crate::digest::EvidenceRef;

        let rec = AttestationRecord {
            name: "verifier-v1".into(),
            item_count: 5,
            falsifier_count: 5,
            status: "verified".into(),
            artifact_hash: "deadbeef".into(),
            tree_commit: "abc123".into(),
            counterexamples_executed: 12,
            counterexamples_survived: 0,
            counterexamples_equivalent: 0,
            record_hash: None,
            signature_algorithm: None,
            signer_public_key: None,
            signature: None,
            ed25519_public_key: None,
            ed25519_signature: None,
            mldsa65_public_key: None,
            mldsa65_signature: None,
        };

        // Content-addressed identity is identical whether `record_hash` / signature fields are populated or not.
        let mut rec_with_hash = rec.clone();
        rec_with_hash.record_hash = Some("external-annotation".into());
        rec_with_hash.signature_algorithm = Some("ed25519".into());
        rec_with_hash.signer_public_key = Some(vec![7u8; 32]);
        rec_with_hash.signature = Some(vec![9u8; 64]);
        rec_with_hash.ed25519_public_key = Some(vec![1u8; 32]);
        rec_with_hash.ed25519_signature = Some(vec![2u8; 64]);
        rec_with_hash.mldsa65_public_key = Some(vec![3u8; 1952]);
        rec_with_hash.mldsa65_signature = Some(vec![4u8; 3309]);

        let ref_a = EvidenceRef::from_addressed(&rec).unwrap();
        let ref_b = EvidenceRef::from_addressed(&rec_with_hash).unwrap();
        assert_eq!(ref_a, ref_b);
        assert_eq!(ref_a.digest.0, rec.compute_digest());

        // Sufficiency is contextual: the same signed verification record is sufficient under a matching
        // environment and insufficient when evaluated under a different required environment.
        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let mut base_record = serde_json::json!({
            "intent_digest": "intent-1",
            "verifier_principal": "verifier-a",
            "environment": "linux-x86_64",
            "issued_at": 1000
        });
        let (_, _, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &base_record).unwrap();
        let sig = sign_ed25519(&ed_sk, &sig_msg).unwrap();
        base_record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(ed_pk));
        base_record["signature_hex"] = serde_json::json!(hex::encode(sig));

        let trusted = vec![ed_pk.to_vec()];
        let sufficient_ctx = serde_json::json!({
            "verification_record": base_record,
            "required_environment": "linux-x86_64",
            "freshness_min_issued_at": 900,
            "expect_sufficiency_check": true
        });
        let insufficient_ctx = serde_json::json!({
            "verification_record": base_record,
            "required_environment": "linux-aarch64",
            "freshness_min_issued_at": 900,
            "expect_sufficiency_check": true
        });

        assert_eq!(
            evaluate_rfc0002_conformance(&sufficient_ctx, &trusted).unwrap(),
            "EVIDENCE_SUFFICIENT"
        );
        assert_eq!(
            evaluate_rfc0002_conformance(&insufficient_ctx, &trusted).unwrap(),
            "RECORD_INSUFFICIENT"
        );
        // Untrusted key set must reject even a validly self-signed record.
        assert_eq!(
            evaluate_rfc0002_conformance(&sufficient_ctx, &[]).unwrap(),
            "SIGNATURE_INVALID"
        );
    }

    #[test]
    fn rfc0002_rejects_unsigned_primary_record_and_unsigned_evidence_items() {
        let unsigned_primary = serde_json::json!({
            "verification_record": {
                "intent_digest": "intent-1",
                "verifier_principal": "verifier-a",
                "environment": "linux-x86_64",
                "issued_at": 1000
            }
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&unsigned_primary, &[]).unwrap(),
            "SIGNATURE_INVALID"
        );

        let unsigned_items = serde_json::json!({
            "evidence_items": [
                {
                    "intent_digest": "intent-1",
                    "verifier_principal": "verifier-a",
                    "result": "CERTIFIED"
                }
            ]
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&unsigned_items, &[]).unwrap(),
            "NEEDS_VERIFICATION"
        );
    }

    #[test]
    fn rfc0002_rejects_untrusted_self_signed_keys_and_unsigned_records() {
        let (trusted_pk, _trusted_sk) = generate_ed25519_keypair();
        let (untrusted_pk, untrusted_sk) = generate_ed25519_keypair();
        let trusted = vec![trusted_pk.to_vec()];

        let unsigned_record = serde_json::json!({
            "intent_digest": "intent-1",
            "verifier_principal": "verifier-a",
            "result": "CERTIFIED",
            "environment": "linux-x86_64",
            "issued_at": 1000
        });

        // 1. Primary record without signature -> SIGNATURE_INVALID
        let missing_sig_case = serde_json::json!({
            "verification_record": unsigned_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&missing_sig_case, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 2. Self-signed primary record with key absent from trusted_keys -> SIGNATURE_INVALID
        let (_, _, sig_msg) =
            canonicalize_rfc0002_object("VerificationRecord", &unsigned_record).unwrap();
        let untrusted_sig = sign_ed25519(&untrusted_sk, &sig_msg).unwrap();
        let mut self_signed_record = unsigned_record.clone();
        self_signed_record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(untrusted_pk));
        self_signed_record["signature_hex"] = serde_json::json!(hex::encode(untrusted_sig));

        let untrusted_case = serde_json::json!({
            "verification_record": self_signed_record
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_case, &trusted).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 3. No trusted_keys supplied at all -> SIGNATURE_INVALID
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_case, &[]).unwrap(),
            "SIGNATURE_INVALID"
        );

        // 4. Unsigned item in evidence_items is discarded (defaults to false) -> NEEDS_VERIFICATION
        let unsigned_items_case = serde_json::json!({
            "evidence_items": [
                {
                    "intent_digest": "intent-1",
                    "verifier_principal": "verifier-a",
                    "result": "CERTIFIED"
                }
            ]
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&unsigned_items_case, &trusted).unwrap(),
            "NEEDS_VERIFICATION"
        );

        // 5. Self-signed item with untrusted key in evidence_items is discarded -> NEEDS_VERIFICATION
        let untrusted_items_case = serde_json::json!({
            "evidence_items": [self_signed_record]
        });
        assert_eq!(
            evaluate_rfc0002_conformance(&untrusted_items_case, &trusted).unwrap(),
            "NEEDS_VERIFICATION"
        );
    }

    #[test]
    fn mldsa65_strict_verification_rejects_empty_and_wrong_contexts() {
        let msg = b"rfc0002-context-separation-test";
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = pq_sk.as_slice().try_into().unwrap();
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();

        // Active signer always emits FIPS204_CTX_RFC0002_V1.
        let strict_sig = sign_mldsa65(&pq_sk, msg).unwrap();
        let strict_outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &strict_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::Strict,
        );
        assert!(strict_outcome.verified);
        assert!(strict_outcome.warnings.is_empty());

        // Pre-cutover empty-context signature MUST be rejected in strict mode.
        let legacy_empty_sig = sk.try_sign(msg, &[]).unwrap();
        #[cfg(not(feature = "legacy-empty-ctx-verify"))]
        assert!(!verify_mldsa65(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk)
        ));
        let empty_strict = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::Strict,
        );
        assert!(!empty_strict.verified);
        assert!(empty_strict.warnings.is_empty());

        // Wrong non-empty context MUST always be rejected.
        let wrong_ctx_sig = sk.try_sign(msg, b"arkhe-afir-v2").unwrap();
        assert!(!verify_mldsa65(
            &pq_pk,
            msg,
            &wrong_ctx_sig,
            std::slice::from_ref(&pq_pk)
        ));
    }

    #[cfg(feature = "legacy-fips204-context-audit")]
    #[test]
    fn mldsa65_legacy_audit_accepts_empty_context_with_warning_and_rejects_wrong_context() {
        let msg = b"rfc0002-legacy-audit-test";
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = pq_sk.as_slice().try_into().unwrap();
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();

        let legacy_empty_sig = sk.try_sign(msg, &[]).unwrap();
        let outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::LegacyAudit,
        );
        assert!(outcome.verified);
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(outcome.warnings[0].code, RFC0002_LEGACY_EMPTY_CONTEXT_USED);
        assert_eq!(
            outcome.warnings[0].sunset_date,
            LEGACY_FIPS204_CONTEXT_SUNSET_DATE
        );
        assert_eq!(
            outcome.warnings[0].removal_ticket,
            LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET
        );

        // Wrong non-empty context MUST still be rejected even in LegacyAudit mode.
        let wrong_ctx_sig = sk.try_sign(msg, b"arkhe-afir-v2").unwrap();
        let wrong_outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &wrong_ctx_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::LegacyAudit,
        );
        assert!(!wrong_outcome.verified);
        assert!(wrong_outcome.warnings.is_empty());
    }

    #[test]
    fn default_manifest_never_enables_legacy_fips204_context_audit() {
        let cargo_toml = include_str!("../../Cargo.toml");
        for line in cargo_toml.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("default") && trimmed.contains('=') {
                assert!(
                    !trimmed.contains("legacy-fips204-context-audit"),
                    "arkhe-rfc0002-attestation default feature must never enable legacy-fips204-context-audit"
                );
            }
        }
    }

    #[test]
    fn mldsa65_uses_named_rfc0002_context_and_gates_legacy_empty_context() {
        let (pk, sk) = generate_mldsa65_keypair().expect("keygen");
        let trusted = vec![pk.clone()];
        let msg = b"arkhe-rfc0002-named-context-test";

        let named_sig = sign_mldsa65(&sk, msg).expect("sign");
        assert!(verify_mldsa65(&pk, msg, &named_sig, &trusted));

        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = sk.as_slice().try_into().unwrap();
        let raw_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();
        let legacy_sig = raw_sk.try_sign(msg, &[]).unwrap();

        #[cfg(not(feature = "legacy-empty-ctx-verify"))]
        {
            assert!(
                !verify_mldsa65(&pk, msg, &legacy_sig, &trusted),
                "legacy empty-context signature must be rejected by default"
            );
        }

        #[cfg(feature = "legacy-empty-ctx-verify")]
        {
            let before = legacy_empty_ctx_verify_count();
            assert!(
                verify_mldsa65(&pk, msg, &legacy_sig, &trusted),
                "legacy empty-context signature must be accepted under legacy-empty-ctx-verify"
            );
            assert_eq!(legacy_empty_ctx_verify_count(), before + 1);
        }
    }
}
