use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use const_oid::db::rfc5280::ID_KP_CODE_SIGNING;
use olpc_cjson::CanonicalFormatter;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigstore::bundle::Bundle as SigstoreBundle;
use sigstore::cosign::bundle::{Payload as RekorPayload, SignedArtifactBundle};
use sigstore::cosign::{Client as CosignClient, CosignCapabilities};
use sigstore::crypto::{CosignVerificationKey, Signature};
use sigstore_protobuf_specs::dev::sigstore::bundle::v1::{
    bundle as pb_bundle, verification_material,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};
use x509_cert::der::Decode;
use x509_cert::Certificate;

#[derive(Error, Debug, PartialEq)]
pub enum VerifyError {
    #[error("Sanitization Failed: File exceeds limits or has invalid format.")]
    SanitizationFailed,
    #[error("Hash Mismatch: Computed hash does not match the expected one.")]
    HashMismatch,
    #[error("Signature Invalid: Failed to verify Sigstore bundle.")]
    SignatureInvalid,
    #[error("Rekor Binding Invalid: Rekor entry does not bind to this artifact. (CVE-2024-53267)")]
    RekorMisbinding,
    #[error("I/O Error.")]
    IoError,
}

/// Tamanho máximo permitido ao ler um arquivo de `trust root` offline (1 MiB).
pub const MAX_TRUST_ROOT_BYTES: usize = 1024 * 1024;

/// Tamanho máximo permitido ao ler um arquivo de bundle Sigstore no CLI (1 MiB).
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

/// Tamanho do buffer fixo usado no cálculo de SHA-256 em streaming (64 KiB).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn read_reader_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, VerifyError> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut content = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut content)
        .map_err(|_| VerifyError::IoError)?;
    if content.len() > max_bytes {
        return Err(VerifyError::SanitizationFailed);
    }
    Ok(content)
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, VerifyError> {
    let file = File::open(path).map_err(|_| VerifyError::IoError)?;
    let metadata = file.metadata().map_err(|_| VerifyError::IoError)?;
    if metadata.is_file() && metadata.len() > max_bytes as u64 {
        return Err(VerifyError::SanitizationFailed);
    }
    read_reader_bounded(file, max_bytes)
}

/// Lê um arquivo UTF-8 com limite estrito de bytes via `File::open` + `Read::take(max_bytes + 1)`.
pub fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> Result<String, VerifyError> {
    let bytes = read_file_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| VerifyError::SanitizationFailed)
}
/// Offline trust root material for fail-closed Sigstore verification without network access.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineTrustRoot {
    /// PEM-encoded Fulcio root (and optional intermediate) CA certificates.
    #[serde(default)]
    pub fulcio_certs_pem: Vec<String>,
    /// PEM-encoded Rekor public keys used to verify Signed Entry Timestamps (SET).
    #[serde(default)]
    pub rekor_public_keys_pem: Vec<String>,
}

impl OfflineTrustRoot {
    pub fn new(fulcio_certs_pem: Vec<String>, rekor_public_keys_pem: Vec<String>) -> Self {
        Self {
            fulcio_certs_pem,
            rekor_public_keys_pem,
        }
    }

    pub fn from_json(raw: &str) -> Result<Self, VerifyError> {
        if raw.len() > MAX_TRUST_ROOT_BYTES {
            return Err(VerifyError::SanitizationFailed);
        }
        serde_json::from_str(raw).map_err(|_| VerifyError::SignatureInvalid)
    }

    pub fn from_file(path: &Path) -> Result<Self, VerifyError> {
        let raw = read_bounded_utf8_file(path, MAX_TRUST_ROOT_BYTES)?;
        Self::from_json(&raw)
    }
}

struct ParsedTrustRoot {
    fulcio_anchors: Vec<TrustAnchor<'static>>,
    rekor_keys: Vec<CosignVerificationKey>,
}

impl ParsedTrustRoot {
    fn from_offline(root: &OfflineTrustRoot) -> Result<Self, VerifyError> {
        if root.fulcio_certs_pem.is_empty() || root.rekor_public_keys_pem.is_empty() {
            return Err(VerifyError::SignatureInvalid);
        }

        let mut fulcio_anchors = Vec::new();
        for pem_bundle in &root.fulcio_certs_pem {
            let blocks = pem::parse_many(pem_bundle).map_err(|_| VerifyError::SignatureInvalid)?;
            if blocks.is_empty() {
                return Err(VerifyError::SignatureInvalid);
            }
            for block in blocks {
                if block.tag() != "CERTIFICATE" {
                    return Err(VerifyError::SignatureInvalid);
                }
                let cert_der = CertificateDer::from(block.into_contents());
                let anchor = webpki::anchor_from_trusted_cert(&cert_der)
                    .map_err(|_| VerifyError::SignatureInvalid)?
                    .to_owned();
                fulcio_anchors.push(anchor);
            }
        }

        if fulcio_anchors.is_empty() {
            return Err(VerifyError::SignatureInvalid);
        }

        let mut rekor_keys = Vec::with_capacity(root.rekor_public_keys_pem.len());
        for key_pem in &root.rekor_public_keys_pem {
            let key = CosignVerificationKey::try_from_pem(key_pem.as_bytes())
                .map_err(|_| VerifyError::SignatureInvalid)?;
            rekor_keys.push(key);
        }

        Ok(Self {
            fulcio_anchors,
            rekor_keys,
        })
    }
}

pub struct ArtifactVerification {
    pub allowlist_max_bytes: usize,
    pub trust_root: Option<OfflineTrustRoot>,
}

impl ArtifactVerification {
    pub fn new() -> Self {
        Self {
            allowlist_max_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB limit (Gate 0)
            trust_root: None,
        }
    }

    pub fn with_trust_root(trust_root: OfflineTrustRoot) -> Self {
        Self {
            allowlist_max_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB limit (Gate 0)
            trust_root: Some(trust_root),
        }
    }

    pub fn set_trust_root(&mut self, trust_root: OfflineTrustRoot) {
        self.trust_root = Some(trust_root);
    }

    pub fn verify_and_load(
        &self,
        filepath: &Path,
        expected_hash: &str,
        bundle_content: &str,
    ) -> Result<Vec<u8>, VerifyError> {
        // Gate 0: Sanitization (bounded read with File::open + .take(limit + 1) to prevent TOCTOU/OOM)
        let content = read_file_bounded(filepath, self.allowlist_max_bytes)?;

        // Gate 1: Hash Calculation and Verification
        let computed_hash = hex::encode(Sha256::digest(&content));

        if computed_hash != expected_hash {
            return Err(VerifyError::HashMismatch);
        }

        // Fail closed when required offline trust root material is omitted or malformed
        let trust_root = self
            .trust_root
            .as_ref()
            .ok_or(VerifyError::SignatureInvalid)?;
        let parsed_trust = ParsedTrustRoot::from_offline(trust_root)?;

        self.verify_bundle_bytes(&content, &computed_hash, bundle_content, &parsed_trust)?;
        Ok(content)
    }

    /// Verifica um artefato em disco usando SHA-256 em streaming com buffer fixo de 64 KiB
    /// e leitura estritamente limitada antes da verificação criptográfica do bundle Sigstore.
    pub fn verify_file_streaming(
        &self,
        filepath: &Path,
        expected_hash: &str,
        bundle_content: &str,
    ) -> Result<u64, VerifyError> {
        // Gate 0 + Gate 1: abertura única + streaming SHA-256 com buffer fixo de 64 KiB (O(1) espaço)
        let mut file = File::open(filepath).map_err(|_| VerifyError::IoError)?;
        let max_bytes_u64 = self.allowlist_max_bytes as u64;
        let mut bounded = (&mut file).take(max_bytes_u64.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        let mut total_bytes: u64 = 0;

        loop {
            let n = bounded.read(&mut buf).map_err(|_| VerifyError::IoError)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes
                .checked_add(n as u64)
                .ok_or(VerifyError::SanitizationFailed)?;
            if total_bytes > max_bytes_u64 {
                return Err(VerifyError::SanitizationFailed);
            }
            hasher.update(&buf[..n]);
        }

        let computed_hash = hex::encode(hasher.finalize());
        if computed_hash != expected_hash {
            return Err(VerifyError::HashMismatch);
        }

        // Falha fechada antes de alocar qualquer buffer para assinatura se o trust root for inválido
        let trust_root = self
            .trust_root
            .as_ref()
            .ok_or(VerifyError::SignatureInvalid)?;
        let parsed_trust = ParsedTrustRoot::from_offline(trust_root)?;

        // Gate 2 & Gate 3: sigstore 0.10 exige &[u8] na verificação de assinatura;
        // rebobinamos o mesmo descritor já aberto com leitura estritamente limitada e rechecagem
        // de tamanho e digest para impedir mutação concorrente.
        file.seek(SeekFrom::Start(0))
            .map_err(|_| VerifyError::IoError)?;
        let content = read_reader_bounded(&mut file, self.allowlist_max_bytes)?;
        if content.len() as u64 != total_bytes {
            return Err(VerifyError::SanitizationFailed);
        }
        if hex::encode(Sha256::digest(&content)) != computed_hash {
            return Err(VerifyError::HashMismatch);
        }

        self.verify_bundle_bytes(&content, &computed_hash, bundle_content, &parsed_trust)?;
        Ok(total_bytes)
    }

    fn verify_bundle_bytes(
        &self,
        content: &[u8],
        computed_hash: &str,
        bundle_content: &str,
        parsed_trust: &ParsedTrustRoot,
    ) -> Result<(), VerifyError> {
        // Gate 2 & Gate 3: Cryptographic Sigstore Bundle, Fulcio Chain, Signature, and Rekor Binding
        if let Ok(cosign_bundle) = serde_json::from_str::<SignedArtifactBundle>(bundle_content) {
            return self.verify_cosign_bundle(
                bundle_content,
                &cosign_bundle,
                content,
                computed_hash,
                parsed_trust,
            );
        }

        if let Ok(pb_bundle) = serde_json::from_str::<SigstoreBundle>(bundle_content) {
            if pb_bundle
                .media_type
                .starts_with("application/vnd.dev.sigstore.bundle")
                && pb_bundle.verification_material.is_some()
                && pb_bundle.content.is_some()
            {
                return self.verify_protobuf_bundle(
                    &pb_bundle,
                    content,
                    computed_hash,
                    parsed_trust,
                );
            }
        }

        // Reject malformed bundles and legacy boolean JSON objects fail-closed
        Err(VerifyError::SignatureInvalid)
    }

    fn verify_cosign_bundle(
        &self,
        raw_bundle: &str,
        bundle: &SignedArtifactBundle,
        content: &[u8],
        computed_hash: &str,
        trust: &ParsedTrustRoot,
    ) -> Result<(), VerifyError> {
        if bundle.rekor_bundle.signed_entry_timestamp.trim().is_empty()
            || bundle.rekor_bundle.payload.body.trim().is_empty()
        {
            return Err(VerifyError::RekorMisbinding);
        }

        // Verify Rekor Signed Entry Timestamp (SET) first so integrated_time and body are authenticated
        let log_id = &bundle.rekor_bundle.payload.log_id;
        let verified_bundle = trust
            .rekor_keys
            .iter()
            .find_map(|rekor_key| {
                let rekor_keys = BTreeMap::from([(log_id.clone(), rekor_key.clone())]);
                SignedArtifactBundle::new_verified(raw_bundle, &rekor_keys).ok()
            })
            .ok_or(VerifyError::SignatureInvalid)?;

        // Decode base64-encoded PEM leaf certificate and verify Fulcio chain & validity window
        let cert_pem_bytes = BASE64_STD
            .decode(&verified_bundle.cert)
            .map_err(|_| VerifyError::SignatureInvalid)?;
        let cert_pem = pem::parse(&cert_pem_bytes).map_err(|_| VerifyError::SignatureInvalid)?;
        if cert_pem.tag() != "CERTIFICATE" {
            return Err(VerifyError::SignatureInvalid);
        }
        let leaf_cert_der = cert_pem.into_contents();

        verify_certificate_chain(
            &leaf_cert_der,
            &[],
            &trust.fulcio_anchors,
            verified_bundle.rekor_bundle.payload.integrated_time,
        )?;

        // Gate 2: Verify artifact signature against the verified leaf certificate
        let cert_pem_str =
            std::str::from_utf8(&cert_pem_bytes).map_err(|_| VerifyError::SignatureInvalid)?;
        CosignClient::verify_blob(cert_pem_str, &verified_bundle.base64_signature, content)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        let artifact_sig_bytes = BASE64_STD
            .decode(&verified_bundle.base64_signature)
            .map_err(|_| VerifyError::SignatureInvalid)?;
        let rekor_body_bytes = BASE64_STD
            .decode(&verified_bundle.rekor_bundle.payload.body)
            .map_err(|_| VerifyError::RekorMisbinding)?;

        // Gate 3: Verify Rekor entry cryptographically binds to computed_hash, signature, and leaf cert
        verify_rekor_body_binding(
            &rekor_body_bytes,
            computed_hash,
            &artifact_sig_bytes,
            &leaf_cert_der,
        )
    }

    fn verify_protobuf_bundle(
        &self,
        bundle: &SigstoreBundle,
        content: &[u8],
        computed_hash: &str,
        trust: &ParsedTrustRoot,
    ) -> Result<(), VerifyError> {
        let verification_material = bundle
            .verification_material
            .as_ref()
            .ok_or(VerifyError::SignatureInvalid)?;

        let cert_chain_der: Vec<Vec<u8>> = match verification_material.content.as_ref() {
            Some(verification_material::Content::X509CertificateChain(chain)) => chain
                .certificates
                .iter()
                .map(|c| c.raw_bytes.clone())
                .collect(),
            Some(verification_material::Content::Certificate(cert)) => {
                vec![cert.raw_bytes.clone()]
            }
            _ => return Err(VerifyError::SignatureInvalid),
        };

        let (leaf_cert_der, intermediates_der) = cert_chain_der
            .split_first()
            .ok_or(VerifyError::SignatureInvalid)?;

        let signature_bytes = match bundle.content.as_ref() {
            Some(pb_bundle::Content::MessageSignature(sig)) => &sig.signature,
            _ => return Err(VerifyError::SignatureInvalid),
        };

        if verification_material.tlog_entries.len() != 1 {
            return Err(VerifyError::RekorMisbinding);
        }
        let tlog_entry = &verification_material.tlog_entries[0];

        let inclusion_promise = tlog_entry
            .inclusion_promise
            .as_ref()
            .ok_or(VerifyError::RekorMisbinding)?;
        if inclusion_promise.signed_entry_timestamp.is_empty()
            || tlog_entry.canonicalized_body.is_empty()
        {
            return Err(VerifyError::RekorMisbinding);
        }

        let log_id = tlog_entry
            .log_id
            .as_ref()
            .ok_or(VerifyError::RekorMisbinding)?;

        // Reconstruct canonical Rekor SET payload and verify against trusted Rekor public keys
        let rekor_payload = RekorPayload {
            body: BASE64_STD.encode(&tlog_entry.canonicalized_body),
            integrated_time: tlog_entry.integrated_time,
            log_index: tlog_entry.log_index,
            log_id: hex::encode(&log_id.key_id),
        };
        let mut canonical_payload = Vec::new();
        let mut serializer = serde_json::Serializer::with_formatter(
            &mut canonical_payload,
            CanonicalFormatter::new(),
        );
        rekor_payload
            .serialize(&mut serializer)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        let set_valid = trust.rekor_keys.iter().any(|rekor_key| {
            rekor_key
                .verify_signature(
                    Signature::Raw(&inclusion_promise.signed_entry_timestamp),
                    &canonical_payload,
                )
                .is_ok()
        });
        if !set_valid {
            return Err(VerifyError::SignatureInvalid);
        }

        // Verify Fulcio certificate chain and validity at Rekor integrated_time
        let leaf_cert = verify_certificate_chain(
            leaf_cert_der,
            intermediates_der,
            &trust.fulcio_anchors,
            tlog_entry.integrated_time,
        )?;

        // Gate 2: Verify artifact signature over content using leaf certificate public key
        let ver_key =
            CosignVerificationKey::try_from(leaf_cert.tbs_certificate().subject_public_key_info())
                .map_err(|_| VerifyError::SignatureInvalid)?;
        ver_key
            .verify_signature(Signature::Raw(signature_bytes), content)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        // Gate 3: Verify Rekor entry binds to computed_hash, signature, and leaf cert
        verify_rekor_body_binding(
            &tlog_entry.canonicalized_body,
            computed_hash,
            signature_bytes,
            leaf_cert_der,
        )
    }
}

impl Default for ArtifactVerification {
    fn default() -> Self {
        Self::new()
    }
}

fn verify_certificate_chain(
    leaf_cert_der: &[u8],
    intermediates_der: &[Vec<u8>],
    trust_anchors: &[TrustAnchor<'_>],
    integrated_time: i64,
) -> Result<Certificate, VerifyError> {
    if integrated_time < 0 {
        return Err(VerifyError::SignatureInvalid);
    }
    let signing_time = integrated_time as u64;

    let leaf_cert =
        Certificate::from_der(leaf_cert_der).map_err(|_| VerifyError::SignatureInvalid)?;
    let not_before = leaf_cert
        .tbs_certificate()
        .validity()
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = leaf_cert
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs();
    if signing_time < not_before || signing_time > not_after {
        return Err(VerifyError::SignatureInvalid);
    }

    let cert_der = CertificateDer::from(leaf_cert_der);
    let end_entity =
        EndEntityCert::try_from(&cert_der).map_err(|_| VerifyError::SignatureInvalid)?;
    let intermediates: Vec<CertificateDer<'_>> = intermediates_der
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let verification_time = UnixTime::since_unix_epoch(Duration::from_secs(signing_time));

    end_entity
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            trust_anchors,
            &intermediates,
            verification_time,
            KeyUsage::required(ID_KP_CODE_SIGNING.as_bytes()),
            None,
            None,
        )
        .map_err(|_| VerifyError::SignatureInvalid)?;

    Ok(leaf_cert)
}

fn verify_rekor_body_binding(
    rekor_body_json: &[u8],
    computed_hash: &str,
    expected_signature: &[u8],
    expected_leaf_cert_der: &[u8],
) -> Result<(), VerifyError> {
    let body: serde_json::Value =
        serde_json::from_slice(rekor_body_json).map_err(|_| VerifyError::RekorMisbinding)?;

    let kind = body
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::RekorMisbinding)?;
    if kind != "hashedrekord" && kind != "rekord" {
        return Err(VerifyError::RekorMisbinding);
    }

    let spec = body.get("spec").ok_or(VerifyError::RekorMisbinding)?;
    let hash_obj = spec
        .get("data")
        .and_then(|d| d.get("hash"))
        .ok_or(VerifyError::RekorMisbinding)?;

    let algorithm = hash_obj
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::RekorMisbinding)?;
    let digest_value = hash_obj
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::RekorMisbinding)?;

    if !algorithm.eq_ignore_ascii_case("sha256") || digest_value != computed_hash {
        return Err(VerifyError::RekorMisbinding);
    }

    let sig_obj = spec.get("signature").ok_or(VerifyError::RekorMisbinding)?;
    let sig_content_b64 = sig_obj
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::RekorMisbinding)?;
    let sig_bytes = BASE64_STD
        .decode(sig_content_b64)
        .map_err(|_| VerifyError::RekorMisbinding)?;
    if sig_bytes != expected_signature {
        return Err(VerifyError::RekorMisbinding);
    }

    let pubkey_content_b64 = sig_obj
        .get("publicKey")
        .and_then(|pk| pk.get("content"))
        .and_then(|v| v.as_str())
        .ok_or(VerifyError::RekorMisbinding)?;
    let pubkey_pem_bytes = BASE64_STD
        .decode(pubkey_content_b64)
        .map_err(|_| VerifyError::RekorMisbinding)?;
    let pubkey_pem = pem::parse(&pubkey_pem_bytes).map_err(|_| VerifyError::RekorMisbinding)?;
    if pubkey_pem.tag() != "CERTIFICATE" || pubkey_pem.contents() != expected_leaf_cert_der {
        return Err(VerifyError::RekorMisbinding);
    }

    Ok(())
}
