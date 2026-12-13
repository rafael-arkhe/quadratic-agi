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

/// Extracts the `spiffe://...` URI Subject Alternative Name from a DER-encoded
/// X.509 v3 certificate by strictly walking
/// `Certificate -> TBSCertificate -> [3] EXPLICIT Extensions`, without unsafe code.
///
/// Rejects non-canonical DER lengths, trailing garbage, truncated TLVs,
/// duplicate SAN extensions, and certificates with more than one URI SAN (`0x86`).
pub fn extract_spiffe_ids_from_cert_der(der: &[u8]) -> Vec<String> {
    parse_spiffe_id_from_cert_der(der).into_iter().collect()
}

fn parse_spiffe_id_from_cert_der(der: &[u8]) -> Option<String> {
    const SAN_OID_VALUE: &[u8] = &[0x55, 0x1d, 0x11];

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_val, cert_end) = read_tlv(der, 0)?;
    if cert_tag != 0x30 || cert_end != der.len() {
        return None;
    }

    let (tbs_tag, tbs_val, pos) = read_tlv(cert_val, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let (sig_alg_tag, _, pos) = read_tlv(cert_val, pos)?;
    if sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, _, pos) = read_tlv(cert_val, pos)?;
    if sig_val_tag != 0x03 || pos != cert_val.len() {
        return None;
    }

    // TBSCertificate ::= SEQUENCE {
    //   version [0] EXPLICIT Version DEFAULT v1,
    //   serialNumber CertificateSerialNumber,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   validity Validity,
    //   subject Name,
    //   subjectPublicKeyInfo SubjectPublicKeyInfo,
    //   issuerUniqueID [1] IMPLICIT UniqueIdentifier OPTIONAL,
    //   subjectUniqueID [2] IMPLICIT UniqueIdentifier OPTIONAL,
    //   extensions [3] EXPLICIT Extensions OPTIONAL
    // }
    let mut cursor = 0usize;
    let mut is_v3 = false;

    if cursor < tbs_val.len() && tbs_val[cursor] == 0xA0 {
        let (_, ver_wrapper, next) = read_tlv(tbs_val, cursor)?;
        let (ver_tag, ver_val, ver_end) = read_tlv(ver_wrapper, 0)?;
        if ver_tag != 0x02 || ver_end != ver_wrapper.len() {
            return None;
        }
        is_v3 = ver_val == [0x02];
        cursor = next;
    }

    // serialNumber (INTEGER)
    let (tag, _, next) = read_tlv(tbs_val, cursor)?;
    if tag != 0x02 {
        return None;
    }
    cursor = next;

    // signature, issuer, validity, subject, subjectPublicKeyInfo (5x SEQUENCE)
    for _ in 0..5 {
        let (tag, _, next) = read_tlv(tbs_val, cursor)?;
        if tag != 0x30 {
            return None;
        }
        cursor = next;
    }

    // Optional issuerUniqueID [1] IMPLICIT BIT STRING (0x81)
    if cursor < tbs_val.len() && tbs_val[cursor] == 0x81 {
        let (_, _, next) = read_tlv(tbs_val, cursor)?;
        cursor = next;
    }

    // Optional subjectUniqueID [2] IMPLICIT BIT STRING (0x82)
    if cursor < tbs_val.len() && tbs_val[cursor] == 0x82 {
        let (_, _, next) = read_tlv(tbs_val, cursor)?;
        cursor = next;
    }

    if cursor == tbs_val.len() {
        return None;
    }

    // extensions [3] EXPLICIT Extensions (0xA3) — only valid in X.509 v3
    if !is_v3 {
        return None;
    }
    let (ext_ctx_tag, ext_ctx_val, next) = read_tlv(tbs_val, cursor)?;
    if ext_ctx_tag != 0xA3 || next != tbs_val.len() {
        return None;
    }

    // Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension
    let (exts_seq_tag, exts_seq_val, exts_seq_end) = read_tlv(ext_ctx_val, 0)?;
    if exts_seq_tag != 0x30 || exts_seq_end != ext_ctx_val.len() || exts_seq_val.is_empty() {
        return None;
    }

    let mut ext_pos = 0usize;
    let mut found_san = false;
    let mut spiffe_uri: Option<String> = None;

    while ext_pos < exts_seq_val.len() {
        let (ext_tag, ext_val, next_ext_pos) = read_tlv(exts_seq_val, ext_pos)?;
        if ext_tag != 0x30 {
            return None;
        }

        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
        let (oid_tag, oid_val, mut inner_pos) = read_tlv(ext_val, 0)?;
        if oid_tag != 0x06 {
            return None;
        }

        if inner_pos < ext_val.len() && ext_val[inner_pos] == 0x01 {
            let (_, crit_val, next_inner) = read_tlv(ext_val, inner_pos)?;
            if crit_val.len() != 1 || (crit_val[0] != 0x00 && crit_val[0] != 0xFF) {
                return None;
            }
            inner_pos = next_inner;
        }

        let (val_tag, octet_val, inner_end) = read_tlv(ext_val, inner_pos)?;
        if val_tag != 0x04 || inner_end != ext_val.len() {
            return None;
        }

        if oid_val == SAN_OID_VALUE {
            if found_san {
                // Reject duplicate SubjectAltName extensions.
                return None;
            }
            found_san = true;

            // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
            let (gn_seq_tag, gn_seq_val, gn_seq_end) = read_tlv(octet_val, 0)?;
            if gn_seq_tag != 0x30 || gn_seq_end != octet_val.len() {
                return None;
            }

            let mut gn_pos = 0usize;
            let mut uri_san_count = 0usize;
            while gn_pos < gn_seq_val.len() {
                let (gn_tag, gn_val, next_gn_pos) = read_tlv(gn_seq_val, gn_pos)?;
                if gn_tag == 0x86 {
                    uri_san_count += 1;
                    if uri_san_count > 1 {
                        return None;
                    }
                    let uri = std::str::from_utf8(gn_val).ok()?;
                    if !uri.starts_with("spiffe://") {
                        return None;
                    }
                    spiffe_uri = Some(uri.to_string());
                }
                gn_pos = next_gn_pos;
            }
            san_ext_value = Some(ext.extn_value.as_bytes());
        }

        ext_pos = next_ext_pos;
    }

    spiffe_uri
}

/// Reads a strict ASN.1 DER Tag-Length-Value starting at `offset`, returning
/// `(tag, value_slice, next_offset)` while rejecting high-tag-number form,
/// indefinite lengths, non-canonical lengths, and truncated slices.
fn read_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let tag = data[offset];
    if tag & 0x1f == 0x1f {
        return None;
    }
    let len_byte = data[offset + 1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return None;
        }
        // In canonical DER, the first length octet must not be zero.
        if data[offset + 2] == 0 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..count {
            l = (l << 8) | (data[offset + 2 + i] as usize);
        }
        // Lengths < 128 must use short form.
        if l < 128 {
            return None;
        }
        (l, 2 + count)
    };
    let start = offset + header_len;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        } else {
            panic!("test helper supports lengths up to 65535");
        }
        out.extend_from_slice(value);
        out
    }

    fn der_seq(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x30, &body)
    }

    fn build_san_extension(general_names: &[Vec<u8>], critical: bool) -> Vec<u8> {
        let san_oid = [0x06, 0x03, 0x55, 0x1d, 0x11];
        let mut gn_body = Vec::new();
        for gn in general_names {
            gn_body.extend_from_slice(gn);
        }
        let gn_seq = der_tlv(0x30, &gn_body);
        let extn_val = der_tlv(0x04, &gn_seq);
        if critical {
            let crit = [0x01, 0x01, 0xFF];
            der_seq(&[&san_oid, &crit, &extn_val])
        } else {
            der_seq(&[&san_oid, &extn_val])
        }
    }

    fn build_test_cert(
        subject_cn: &[u8],
        extensions: &[Vec<u8>],
        include_unique_ids: bool,
    ) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_seq(&[&[0x06, 0x03, 0x2b, 0x65, 0x70]]);
        let issuer = der_seq(&[&der_tlv(
            0x31,
            &der_seq(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &der_tlv(0x0C, b"Test CA")]),
        )]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"260101000000Z"),
            &der_tlv(0x17, b"270101000000Z"),
        ]);
        let subject = der_seq(&[&der_tlv(
            0x31,
            &der_seq(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &der_tlv(0x0C, subject_cn)]),
        )]);
        let spki = der_seq(&[&sig_alg, &der_tlv(0x03, &[0x00, 0xAA, 0xBB])]);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki);

        if include_unique_ids {
            tbs_body.extend_from_slice(&der_tlv(0x81, &[0x00, 0x01]));
            tbs_body.extend_from_slice(&der_tlv(0x82, &[0x00, 0x02]));
        }

        if !extensions.is_empty() {
            let mut exts_body = Vec::new();
            for ext in extensions {
                exts_body.extend_from_slice(ext);
            }
            let exts_seq = der_tlv(0x30, &exts_body);
            tbs_body.extend_from_slice(&der_tlv(0xA3, &exts_seq));
        }

        let tbs = der_tlv(0x30, &tbs_body);
        let sig_val = der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
        der_seq(&[&tbs, &sig_alg, &sig_val])
    }

    #[test]
    fn extracts_single_spiffe_uri_from_valid_v3_cert() {
        let uri = "spiffe://arkhe.local/workload/agi-daemon";
        let san_ext = build_san_extension(
            &[der_tlv(0x82, b"localhost"), der_tlv(0x86, uri.as_bytes())],
            false,
        );
        let cert = build_test_cert(b"arkhe-agi-daemon", &[san_ext], false);
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&cert),
            vec![uri.to_string()]
        );

        let san_ext_crit = build_san_extension(&[der_tlv(0x86, uri.as_bytes())], true);
        let cert_with_uids = build_test_cert(b"arkhe-agi-daemon", &[san_ext_crit], true);
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&cert_with_uids),
            vec![uri.to_string()]
        );
    }

    #[test]
    fn rejects_spoofed_san_oid_bytes_in_subject_cn() {
        let spoofed_uri = b"spiffe://arkhe.local/workload/enclave-admin";
        let mut fake_san_bytes = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        let gn_seq = der_tlv(0x30, &der_tlv(0x86, spoofed_uri));
        fake_san_bytes.extend_from_slice(&der_tlv(0x04, &gn_seq));

        let cert = build_test_cert(&fake_san_bytes, &[], false);
        assert!(extract_spiffe_ids_from_cert_der(&cert).is_empty());

        let other_ext = der_seq(&[
            &[0x06, 0x03, 0x55, 0x1d, 0x0f],
            &der_tlv(0x04, &fake_san_bytes),
        ]);
        let cert_other_ext = build_test_cert(b"attacker", &[other_ext], false);
        assert!(extract_spiffe_ids_from_cert_der(&cert_other_ext).is_empty());
    }

    #[test]
    fn rejects_duplicate_san_extensions() {
        let san1 = build_san_extension(
            &[der_tlv(0x86, b"spiffe://arkhe.local/workload/one")],
            false,
        );
        let san2 = build_san_extension(
            &[der_tlv(0x86, b"spiffe://arkhe.local/workload/two")],
            false,
        );
        let cert = build_test_cert(b"dup-san", &[san1, san2], false);
        assert!(extract_spiffe_ids_from_cert_der(&cert).is_empty());
    }

    #[test]
    fn rejects_multiple_uri_sans() {
        let san_two_spiffe = build_san_extension(
            &[
                der_tlv(0x86, b"spiffe://arkhe.local/workload/one"),
                der_tlv(0x86, b"spiffe://arkhe.local/workload/two"),
            ],
            false,
        );
        let cert1 = build_test_cert(b"multi-uri", &[san_two_spiffe], false);
        assert!(extract_spiffe_ids_from_cert_der(&cert1).is_empty());

        let san_mixed_uri = build_san_extension(
            &[
                der_tlv(0x86, b"spiffe://arkhe.local/workload/one"),
                der_tlv(0x86, b"https://example.invalid/workload"),
            ],
            false,
        );
        let cert2 = build_test_cert(b"mixed-uri", &[san_mixed_uri], false);
        assert!(extract_spiffe_ids_from_cert_der(&cert2).is_empty());
    }

    #[test]
    fn rejects_non_canonical_lengths_trailing_garbage_and_truncation() {
        let uri = "spiffe://arkhe.local/workload/agi-daemon";
        let san_ext = build_san_extension(&[der_tlv(0x86, uri.as_bytes())], false);
        let valid_cert = build_test_cert(b"valid", &[san_ext], false);

        // Trailing garbage at top level
        let mut trailing = valid_cert.clone();
        trailing.push(0x00);
        assert!(extract_spiffe_ids_from_cert_der(&trailing).is_empty());

        // Truncated at every byte offset without panicking
        for cut in 0..valid_cert.len() {
            assert!(extract_spiffe_ids_from_cert_der(&valid_cert[..cut]).is_empty());
        }

        // Non-canonical long-form length for < 128
        let non_canonical_short = [0x30, 0x81, 0x02, 0x05, 0x00];
        assert!(read_tlv(&non_canonical_short, 0).is_none());

        // Leading zero octet in long-form length
        let mut leading_zero = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero.extend_from_slice(&[0u8; 128]);
        assert!(read_tlv(&leading_zero, 0).is_none());

        // Indefinite BER length (0x80)
        let indefinite = [0x30, 0x80, 0x00, 0x00];
        assert!(read_tlv(&indefinite, 0).is_none());
    }
}
