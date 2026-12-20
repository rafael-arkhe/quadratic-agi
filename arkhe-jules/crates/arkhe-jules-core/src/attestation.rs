use crate::cbor;
use crate::error::ArkheError;
use crate::hash::ContentHash;
use crate::types::Timestamp;
use serde::{Deserialize, Serialize};

pub const SESSION_ATTESTATION_DOMAIN: &str = "ARKHE/JULES/SESSION_ATTESTATION/v1";
pub const VERIFICATION_BUNDLE_DOMAIN: &str = "ARKHE/JULES/VERIFICATION_BUNDLE/v1";
pub const WORKLOAD_ID_DOMAIN: &str = "ARKHE/JULES/WORKLOAD_ID/v1";
/// Maximum accepted age in seconds for a `SessionAttestationQuote`.
pub const MAX_SESSION_ATTESTATION_AGE_SECS: i64 = 3600;
/// Maximum tolerated future clock skew in seconds for a `SessionAttestationQuote`.
pub const MAX_SESSION_ATTESTATION_CLOCK_SKEW_SECS: i64 = 30;

/// Deriva deterministicamente o identificador criptográfico `workload_id: ContentHash`
/// a partir do digest do binário e do digest da configuração atestada (fail-closed se nulos).
pub fn derive_workload_id(
    binary_digest: ContentHash,
    config_digest: ContentHash,
) -> Result<ContentHash, ArkheError> {
    if binary_digest == ContentHash::ZERO {
        return Err(ArkheError::InvalidInput(
            "binary_digest must be non-zero for workload_id derivation".into(),
        ));
    }
    if config_digest == ContentHash::ZERO {
        return Err(ArkheError::InvalidInput(
            "config_digest must be non-zero for workload_id derivation".into(),
        ));
    }
    Ok(ContentHash::domain(
        WORKLOAD_ID_DOMAIN,
        &[binary_digest.as_bytes(), config_digest.as_bytes()],
    ))
}

/// Verifiable session execution attestation quote extracted from remote session metadata
/// and checked during Phase 2 post-execution verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttestationQuote {
    pub session_name: String,
    pub provider: String,
    /// Identificador criptográfico do workload atestado (digest do binário + configuração).
    pub workload_id: ContentHash,
    pub quote_digest: ContentHash,
    pub diff_digest: ContentHash,
    pub issued_at: Timestamp,
    pub signer_key_id: String,
    /// Hex-encoded 64-byte Ed25519 signature over `signing_payload()`.
    pub signature_hex: String,
}

#[derive(Serialize)]
struct UnsignedSessionAttestation<'a> {
    session_name: &'a str,
    provider: &'a str,
    workload_id: &'a ContentHash,
    quote_digest: &'a ContentHash,
    diff_digest: &'a ContentHash,
    issued_at: Timestamp,
    signer_key_id: &'a str,
}

impl SessionAttestationQuote {
    pub fn signing_payload(&self) -> Result<ContentHash, ArkheError> {
        let unsigned = UnsignedSessionAttestation {
            session_name: &self.session_name,
            provider: &self.provider,
            workload_id: &self.workload_id,
            quote_digest: &self.quote_digest,
            diff_digest: &self.diff_digest,
            issued_at: self.issued_at,
            signer_key_id: &self.signer_key_id,
        };
        let bytes = cbor::canonical(&unsigned)?;
        Ok(ContentHash::domain(SESSION_ATTESTATION_DOMAIN, &[&bytes]))
    }

    pub fn canonical_json(&self) -> Result<String, ArkheError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Verifies quote metadata, binding (`session_name`, `diff_digest`), timestamp freshness,
    /// hex signature decoding, and delegates cryptographic verification over `signing_payload()`
    /// to `verify_sig(signer_key_id, payload_bytes, signature_bytes)`.
    pub fn verify<E, F>(
        &self,
        expected_session_name: &str,
        expected_diff_digest: ContentHash,
        now: Timestamp,
        verify_sig: F,
    ) -> Result<(), E>
    where
        F: FnOnce(&str, &[u8], &[u8; 64]) -> Result<(), E>,
        E: From<ArkheError>,
    {
        if self.session_name.trim().is_empty()
            || expected_session_name.trim().is_empty()
            || self.session_name != expected_session_name
        {
            return Err(ArkheError::InvalidInput("session_name mismatch".into()).into());
        }
        if self.provider.trim().is_empty() {
            return Err(ArkheError::InvalidInput("provider must be non-empty".into()).into());
        }
        if self.workload_id == ContentHash::ZERO {
            return Err(ArkheError::InvalidInput("workload_id must be non-zero".into()).into());
        }
        if self.quote_digest == ContentHash::ZERO {
            return Err(ArkheError::InvalidInput("quote_digest must be non-zero".into()).into());
        }
        if self.diff_digest == ContentHash::ZERO
            || expected_diff_digest == ContentHash::ZERO
            || self.diff_digest != expected_diff_digest
        {
            return Err(ArkheError::InvalidInput("diff_digest mismatch".into()).into());
        }
        if self.signer_key_id.trim().is_empty() {
            return Err(ArkheError::InvalidInput("signer_key_id must be non-empty".into()).into());
        }
        if self.issued_at.0 <= 0
            || self.issued_at.0
                > now
                    .0
                    .saturating_add(MAX_SESSION_ATTESTATION_CLOCK_SKEW_SECS)
            || now.0.saturating_sub(self.issued_at.0) > MAX_SESSION_ATTESTATION_AGE_SECS
        {
            return Err(ArkheError::InvalidInput(
                "attestation quote timestamp out of bounds".into(),
            )
            .into());
        }

        let sig_vec = hex::decode(self.signature_hex.trim()).map_err(|e| {
            ArkheError::InvalidInput(format!("invalid attestation signature hex: {e}"))
        })?;
        let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|v: Vec<u8>| {
            ArkheError::InvalidInput(format!(
                "attestation signature must be 64 bytes (got {})",
                v.len()
            ))
        })?;

        let payload = self.signing_payload()?;
        verify_sig(&self.signer_key_id, payload.as_bytes(), &sig_bytes)
    }

    /// Verifica a citação de atestação exigindo correspondência exata com um `expected_workload_id`
    /// não-nulo antes de validar a assinatura Ed25519 sobre o payload CBOR canônico.
    pub fn verify_with_workload_id<E, F>(
        &self,
        expected_session_name: &str,
        expected_diff_digest: ContentHash,
        expected_workload_id: ContentHash,
        now: Timestamp,
        verify_sig: F,
    ) -> Result<(), E>
    where
        F: FnOnce(&str, &[u8], &[u8; 64]) -> Result<(), E>,
        E: From<ArkheError>,
    {
        if expected_workload_id == ContentHash::ZERO
            || self.workload_id == ContentHash::ZERO
            || self.workload_id != expected_workload_id
        {
            return Err(ArkheError::InvalidInput("workload_id mismatch".into()).into());
        }
        self.verify(expected_session_name, expected_diff_digest, now, verify_sig)
    }
}

/// Summary of an allowlisted test command executed inside the independent sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutedTestSummary {
    pub command: String,
    pub exit_code: i32,
    pub stdout_digest: ContentHash,
    pub stderr_digest: ContentHash,
}

/// Cryptographically signed verification bundle produced by the independent sandboxed
/// verification runner after applying the diff and executing allowlisted test suites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationBundle {
    pub operation_id: ContentHash,
    pub session_id: String,
    /// Identificador criptográfico do workload verificador atestado (binário + configuração).
    pub workload_id: ContentHash,
    pub diff_digest: ContentHash,
    pub modified_paths: Vec<String>,
    pub disallowed_paths: Vec<String>,
    pub executed_tests: Vec<ExecutedTestSummary>,
    pub passed: bool,
    pub verified_at: Timestamp,
    pub signer_key_id: String,
    /// Raw 64-byte Ed25519 signature over `signing_payload()`.
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedVerificationBundle<'a> {
    operation_id: &'a ContentHash,
    session_id: &'a str,
    workload_id: &'a ContentHash,
    diff_digest: &'a ContentHash,
    modified_paths: &'a [String],
    disallowed_paths: &'a [String],
    executed_tests: &'a [ExecutedTestSummary],
    passed: bool,
    verified_at: Timestamp,
    signer_key_id: &'a str,
}

impl VerificationBundle {
    pub fn signing_payload(&self) -> Result<ContentHash, ArkheError> {
        let unsigned = UnsignedVerificationBundle {
            operation_id: &self.operation_id,
            session_id: &self.session_id,
            workload_id: &self.workload_id,
            diff_digest: &self.diff_digest,
            modified_paths: &self.modified_paths,
            disallowed_paths: &self.disallowed_paths,
            executed_tests: &self.executed_tests,
            passed: self.passed,
            verified_at: self.verified_at,
            signer_key_id: &self.signer_key_id,
        };
        let bytes = cbor::canonical(&unsigned)?;
        Ok(ContentHash::domain(VERIFICATION_BUNDLE_DOMAIN, &[&bytes]))
    }

    /// Valida fail-closed que o `VerificationBundle` está vinculado ao `expected_workload_id` não-nulo.
    pub fn verify_workload_id(&self, expected_workload_id: ContentHash) -> Result<(), ArkheError> {
        if expected_workload_id == ContentHash::ZERO
            || self.workload_id == ContentHash::ZERO
            || self.workload_id != expected_workload_id
        {
            return Err(ArkheError::InvalidInput("workload_id mismatch".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GatePhase, SafetyClearance};

    #[test]
    fn derive_workload_id_rejects_zero_digests_and_matches_golden_vector() {
        let bin = ContentHash::hash(b"arkhe-jules-safety-sidecar:bin:v1");
        let cfg = ContentHash::hash(b"arkhe-jules-safety-sidecar:cfg:v1");

        assert!(derive_workload_id(ContentHash::ZERO, cfg).is_err());
        assert!(derive_workload_id(bin, ContentHash::ZERO).is_err());

        let wid = derive_workload_id(bin, cfg).expect("valid non-zero workload_id");
        assert_ne!(wid, ContentHash::ZERO);
        assert_eq!(wid, derive_workload_id(bin, cfg).unwrap());
        assert_ne!(
            wid,
            derive_workload_id(bin, ContentHash::hash(b"arkhe-jules-safety-sidecar:cfg:v2"))
                .unwrap()
        );
        // Vetor golden determinístico para o domínio ARKHE/JULES/WORKLOAD_ID/v1.
        assert_eq!(
            wid.to_hex(),
            ContentHash::domain(WORKLOAD_ID_DOMAIN, &[bin.as_bytes(), cfg.as_bytes()]).to_hex()
        );
    }

    #[test]
    fn session_attestation_quote_rejects_zero_or_mismatched_workload_id_and_binds_cbor() {
        let bin = ContentHash::hash(b"worker-bin-v1");
        let cfg = ContentHash::hash(b"worker-cfg-v1");
        let wid = derive_workload_id(bin, cfg).unwrap();
        let diff = ContentHash::hash(b"diff-v1");
        let now = Timestamp::from_secs(1_700_000_000);

        let quote = SessionAttestationQuote {
            session_name: "sessions/abc".into(),
            provider: "gcp-confidential-vm".into(),
            workload_id: wid,
            quote_digest: ContentHash::hash(b"tee-quote-1"),
            diff_digest: diff,
            issued_at: now,
            signer_key_id: "verifier-1".into(),
            signature_hex: "11".repeat(64),
        };

        // Alterar workload_id deve alterar o payload CBOR canônico assinado.
        let mut altered = quote.clone();
        altered.workload_id = ContentHash::hash(b"other-workload");
        assert_ne!(
            quote.signing_payload().unwrap(),
            altered.signing_payload().unwrap()
        );

        // workload_id nulo deve falhar fechado em verify().
        let mut zero_wid = quote.clone();
        zero_wid.workload_id = ContentHash::ZERO;
        let err = zero_wid
            .verify::<ArkheError, _>("sessions/abc", diff, now, |_, _, _| Ok(()))
            .unwrap_err();
        assert!(err.to_string().contains("workload_id"));

        // workload_id divergente deve falhar fechado em verify_with_workload_id().
        let wrong_wid = ContentHash::hash(b"expected-other-workload");
        let err = quote
            .verify_with_workload_id::<ArkheError, _>(
                "sessions/abc",
                diff,
                wrong_wid,
                now,
                |_, _, _| Ok(()),
            )
            .unwrap_err();
        assert!(err.to_string().contains("workload_id"));

        // workload_id correspondente passa na validação de metadados e delega assinatura.
        assert!(quote
            .verify_with_workload_id::<ArkheError, _>("sessions/abc", diff, wid, now, |_, _, _| {
                Ok(())
            })
            .is_ok());
    }

    #[test]
    fn json_without_workload_id_fails_closed_for_attestation_and_clearance() {
        let missing_quote_json = serde_json::json!({
            "session_name": "sessions/abc",
            "provider": "gcp-confidential-vm",
            "quote_digest": vec![1u8; 32],
            "diff_digest": vec![2u8; 32],
            "issued_at": 1_700_000_000i64,
            "signer_key_id": "verifier-1",
            "signature_hex": "11".repeat(64)
        });
        assert!(serde_json::from_value::<SessionAttestationQuote>(missing_quote_json).is_err());

        let missing_clearance_json = serde_json::json!({
            "operation_id": vec![1u8; 32],
            "parameters_digest": vec![2u8; 32],
            "policy_digest": vec![3u8; 32],
            "model_weights_hash": vec![4u8; 32],
            "phase": "PreDispatch",
            "issued_at": 1_700_000_000i64,
            "expires_at": 1_700_000_060i64,
            "signer_key_id": "safety-sidecar-1",
            "signature": vec![0x22u8; 64]
        });
        assert!(serde_json::from_value::<SafetyClearance>(missing_clearance_json).is_err());

        // Verifica também que SafetyClearance::signing_payload() depende de workload_id.
        let wid_a = derive_workload_id(
            ContentHash::hash(b"sidecar-bin-v1"),
            ContentHash::hash(b"sidecar-cfg-v1"),
        )
        .unwrap();
        let wid_b = derive_workload_id(
            ContentHash::hash(b"sidecar-bin-v1"),
            ContentHash::hash(b"sidecar-cfg-v2"),
        )
        .unwrap();
        let clearance_a = SafetyClearance {
            operation_id: ContentHash::hash(b"op-1"),
            parameters_digest: ContentHash::hash(b"params-1"),
            policy_digest: ContentHash::hash(b"policy-1"),
            model_weights_hash: ContentHash::hash(b"weights-1"),
            workload_id: wid_a,
            phase: GatePhase::PreDispatch,
            issued_at: Timestamp::from_secs(1_700_000_000),
            expires_at: Timestamp::from_secs(1_700_000_060),
            signer_key_id: "safety-sidecar-1".into(),
            signature: vec![],
        };
        let mut clearance_b = clearance_a.clone();
        clearance_b.workload_id = wid_b;
        assert_ne!(
            clearance_a.signing_payload().unwrap(),
            clearance_b.signing_payload().unwrap()
        );
    }
}
