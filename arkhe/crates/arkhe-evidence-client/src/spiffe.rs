//! SPIFFE/SPIRE workload identity validation and strict X.509-SVID SAN URI extraction.

use x509_cert::certificate::Version;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

use crate::types::EvidentialError;

/// Validated SPIFFE ID of the form `spiffe://<trust-domain>/<workload-path>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeIdentity {
    uri: String,
    trust_domain: String,
    path: String,
}

impl SpiffeIdentity {
    /// Parses and validates a SPIFFE URI according to the SPIFFE specification.
    pub fn parse(uri: impl Into<String>) -> Result<Self, EvidentialError> {
        let uri = uri.into();
        let rest = uri.strip_prefix("spiffe://").ok_or_else(|| {
            EvidentialError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID must start with spiffe://, got `{uri}`"
            ))
        })?;
        if rest.contains('?') || rest.contains('#') {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID must not contain query or fragment: `{uri}`"
            )));
        }
        let (trust_domain, path) = match rest.split_once('/') {
            Some((td, p)) => (td, p),
            None => {
                return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                    "SPIFFE ID must include a workload path: `{uri}`"
                )));
            }
        };
        if trust_domain.is_empty()
            || !trust_domain.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
            })
        {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "invalid SPIFFE trust domain `{trust_domain}`"
            )));
        }
        if path.is_empty()
            || path.split('/').any(|seg| {
                seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            })
        {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "invalid SPIFFE workload path `{path}`"
            )));
        }
        let trust_domain = trust_domain.to_string();
        let path = format!("/{path}");
        Ok(Self {
            uri,
            trust_domain,
            path,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.uri
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn workload_path(&self) -> &str {
        &self.path
    }
}

/// Strictly parses a DER-encoded X.509-SVID v3 certificate and extracts its
/// single validated SPIFFE ID from the `SubjectAltName` extension (OID `2.5.29.17`).
///
/// Rejects malformed DER, non-v3 certificates, missing or duplicate SAN extensions,
/// zero or multiple URI SAN entries, and invalid SPIFFE URIs.
pub fn extract_spiffe_id_from_cert_der(der: &[u8]) -> Result<SpiffeIdentity, EvidentialError> {
    let cert = Certificate::from_der(der).map_err(|e| {
        EvidentialError::SpiffeIdentityMismatch(format!("invalid X.509 DER certificate: {e}"))
    })?;

    if cert.tbs_certificate.version != Version::V3 {
        return Err(EvidentialError::SpiffeIdentityMismatch(
            "X.509-SVID certificate must be version v3".to_string(),
        ));
    }

    let extensions = cert.tbs_certificate.extensions.as_ref().ok_or_else(|| {
        EvidentialError::SpiffeIdentityMismatch(
            "X.509-SVID certificate has no extensions".to_string(),
        )
    })?;

    let mut san_ext_value: Option<&[u8]> = None;
    for ext in extensions {
        if ext.extn_id == SubjectAltName::OID {
            if san_ext_value.is_some() {
                return Err(EvidentialError::SpiffeIdentityMismatch(
                    "X.509-SVID certificate contains duplicate SubjectAltName extensions"
                        .to_string(),
                ));
            }
            san_ext_value = Some(ext.extn_value.as_bytes());
        }
    }

    let san_bytes = san_ext_value.ok_or_else(|| {
        EvidentialError::SpiffeIdentityMismatch(
            "SubjectAltName extension (2.5.29.17) missing from X.509-SVID certificate".to_string(),
        )
    })?;

    let san = SubjectAltName::from_der(san_bytes).map_err(|e| {
        EvidentialError::SpiffeIdentityMismatch(format!(
            "invalid SubjectAltName extension DER: {e}"
        ))
    })?;

    let mut uri_sans = Vec::new();
    for name in &san.0 {
        if let GeneralName::UniformResourceIdentifier(uri) = name {
            uri_sans.push(uri.as_str());
        }
    }

    if uri_sans.len() != 1 {
        return Err(EvidentialError::SpiffeIdentityMismatch(format!(
            "X.509-SVID certificate must contain exactly one URI SAN, found {}",
            uri_sans.len()
        )));
    }

    SpiffeIdentity::parse(uri_sans[0])
}

/// Extracts the single validated `spiffe://...` URI Subject Alternative Name from
/// a DER-encoded X.509-SVID v3 certificate without unsafe code.
///
/// Returns an empty vector for malformed DER, duplicate SAN extensions, zero or
/// multiple URI SANs, or invalid SPIFFE URIs.
pub fn extract_spiffe_ids_from_cert_der(der: &[u8]) -> Vec<String> {
    extract_spiffe_id_from_cert_der(der)
        .map(|id| vec![id.as_str().to_string()])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DnType, KeyPair, SanType};
    use x509_cert::der::Encode;

    fn build_cert_der(sans: Vec<SanType>, custom_exts: Vec<CustomExtension>) -> Vec<u8> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "arkhe-spiffe-test");
        params.subject_alt_names = sans;
        params.custom_extensions = custom_exts;
        let key = KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key).expect("self-signed cert");
        cert.der().as_ref().to_vec()
    }

    #[test]
    fn accepts_valid_single_spiffe_uri_san_with_and_without_dns() {
        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let der_uri_only = build_cert_der(vec![SanType::URI(spiffe.try_into().unwrap())], vec![]);
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&der_uri_only),
            vec![spiffe]
        );
        assert_eq!(
            extract_spiffe_id_from_cert_der(&der_uri_only)
                .expect("valid single URI SAN")
                .as_str(),
            spiffe
        );

        let der_with_dns = build_cert_der(
            vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::URI(spiffe.try_into().unwrap()),
            ],
            vec![],
        );
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&der_with_dns),
            vec![spiffe]
        );
    }

    #[test]
    fn rejects_malformed_der_and_trailing_bytes() {
        assert!(extract_spiffe_ids_from_cert_der(&[]).is_empty());
        assert!(extract_spiffe_ids_from_cert_der(&[0x30, 0x03, 0x01, 0x02]).is_empty());

        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let valid_der = build_cert_der(vec![SanType::URI(spiffe.try_into().unwrap())], vec![]);

        let mut trailing = valid_der.clone();
        trailing.push(0x00);
        assert!(extract_spiffe_id_from_cert_der(&trailing).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&trailing).is_empty());

        for cut in 0..valid_der.len() {
            assert!(extract_spiffe_ids_from_cert_der(&valid_der[..cut]).is_empty());
        }
    }

    #[test]
    fn rejects_spoofed_san_oid_bytes_in_non_san_extension() {
        let uri = b"spiffe://arkhe.local/ns/ops/sa/spoofed";
        let mut general_name = vec![0x86, uri.len() as u8];
        general_name.extend_from_slice(uri);
        let mut seq = vec![0x30, general_name.len() as u8];
        seq.extend_from_slice(&general_name);
        let mut octet = vec![0x04, seq.len() as u8];
        octet.extend_from_slice(&seq);
        let mut spoofed_payload = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        spoofed_payload.extend_from_slice(&octet);

        let custom =
            CustomExtension::from_oid_content(&[1, 2, 840, 113549, 1, 9, 99], spoofed_payload);
        let der = build_cert_der(vec![], vec![custom]);

        assert!(extract_spiffe_id_from_cert_der(&der).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der).is_empty());
    }

    #[test]
    fn rejects_duplicate_san_extensions() {
        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let uri = spiffe.as_bytes();
        let mut general_name = vec![0x86, uri.len() as u8];
        general_name.extend_from_slice(uri);
        let mut seq = vec![0x30, general_name.len() as u8];
        seq.extend_from_slice(&general_name);

        let dup_san = CustomExtension::from_oid_content(&[2, 5, 29, 17], seq);
        let der = build_cert_der(
            vec![SanType::URI(spiffe.try_into().unwrap())],
            vec![dup_san],
        );

        let parsed = Certificate::from_der(&der).expect("valid DER with duplicate SAN");
        let san_count = parsed
            .tbs_certificate
            .extensions
            .as_ref()
            .unwrap()
            .iter()
            .filter(|e| e.extn_id == SubjectAltName::OID)
            .count();
        assert_eq!(san_count, 2);

        let err = extract_spiffe_id_from_cert_der(&der).unwrap_err();
        assert!(matches!(err, EvidentialError::SpiffeIdentityMismatch(_)));
        assert!(extract_spiffe_ids_from_cert_der(&der).is_empty());
        let _ = parsed.to_der().expect("re-encode");
    }

    #[test]
    fn rejects_zero_or_multiple_uri_sans_and_non_spiffe_uri() {
        let der_no_uri = build_cert_der(
            vec![SanType::DnsName("localhost".try_into().unwrap())],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_no_uri).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_no_uri).is_empty());

        let der_two_spiffe = build_cert_der(
            vec![
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/one".try_into().unwrap()),
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/two".try_into().unwrap()),
            ],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_two_spiffe).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_two_spiffe).is_empty());

        let der_spiffe_and_https = build_cert_der(
            vec![
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/one".try_into().unwrap()),
                SanType::URI("https://arkhe.local/workload".try_into().unwrap()),
            ],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_spiffe_and_https).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_spiffe_and_https).is_empty());

        let der_https_only = build_cert_der(
            vec![SanType::URI(
                "https://arkhe.local/workload".try_into().unwrap(),
            )],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_https_only).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_https_only).is_empty());
    }
}
