use crate::cbor;
use crate::error::ArkheError;
use crate::hash::ContentHash;
use crate::types::Timestamp;
use serde::{Deserialize, Serialize};

pub const SESSION_ATTESTATION_DOMAIN: &str = "ARKHE/JULES/SESSION_ATTESTATION/v1";
pub const VERIFICATION_BUNDLE_DOMAIN: &str = "ARKHE/JULES/VERIFICATION_BUNDLE/v1";

/// Verifiable session execution attestation quote extracted from remote session metadata
/// and checked during Phase 2 post-execution verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttestationQuote {
    pub session_name: String,
    pub provider: String,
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
}
