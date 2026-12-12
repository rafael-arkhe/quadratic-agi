use arkhe_core::Digest32;
use der::{Decode, Encode};
use p256::ecdsa::{signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x509_cert::Certificate;

/// Google Android Key Attestation X.509 extension OID (`1.3.6.1.4.1.11129.2.1.17`).
pub const ANDROID_KEY_ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    pub attestation_blob: Vec<u8>,
    pub verified_boot_state: String, // e.g., "VERIFIED_GREEN"
    pub verified_boot_key: Digest32,
    pub os_patch_level: u32,
}

/// Android KeyMint SecurityLevel enum per Google Key Attestation ASN.1 schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityLevel {
    Software = 0,
    TrustedEnvironment = 1,
    StrongBox = 2,
}

impl SecurityLevel {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Software),
            1 => Some(Self::TrustedEnvironment),
            2 => Some(Self::StrongBox),
            _ => None,
        }
    }
}

/// Android VerifiedBootState enum per Google Key Attestation ASN.1 schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifiedBootState {
    Verified = 0,
    SelfSigned = 1,
    Unverified = 2,
    Failed = 3,
}

impl VerifiedBootState {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Verified),
            1 => Some(Self::SelfSigned),
            2 => Some(Self::Unverified),
            3 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Parsed Google Android Hardware Attestation `KeyDescription` ASN.1 extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidKeyDescription {
    pub attestation_version: u64,
    pub attestation_security_level: SecurityLevel,
    pub keymint_version: u64,
    pub keymint_security_level: SecurityLevel,
    pub attestation_challenge: Vec<u8>,
    pub verified_boot_state: VerifiedBootState,
    pub verified_boot_key: Digest32,
    pub device_locked: bool,
    pub os_patch_level: u32,
}

/// Policy governing Google Hardware Attestation X.509 validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleAttestationPolicy {
    /// Pinned Google Hardware Attestation Root CA certificates in DER format.
    pub trusted_root_certs_der: Vec<Vec<u8>>,
    /// Revoked certificate serial numbers (from Google Hardware Attestation CRL).
    pub revoked_serial_numbers: Vec<Vec<u8>>,
    /// Minimum acceptable Android OS patch level in YYYYMM format (e.g., 202601).
    pub min_os_patch_level: u32,
    /// Require StrongBox hardware security level for both attestation and KeyMint.
    pub require_strongbox: bool,
    /// Require `VerifiedBootState::Verified` (GREEN) and `device_locked == true`.
    pub require_verified_boot_green: bool,
    /// Optional expected `verified_boot_key` digest.
    pub expected_verified_boot_key: Option<Digest32>,
    /// Optional current UNIX timestamp (seconds) to check certificate validity windows.
    pub now_unix_secs: Option<u64>,
}

impl GoogleAttestationPolicy {
    pub fn strict(trusted_root_certs_der: Vec<Vec<u8>>, min_os_patch_level: u32) -> Self {
        Self {
            trusted_root_certs_der,
            revoked_serial_numbers: Vec::new(),
            min_os_patch_level,
            require_strongbox: true,
            require_verified_boot_green: true,
            expected_verified_boot_key: None,
            now_unix_secs: None,
        }
    }
}

/// Result of successful X.509 chain + KeyDescription verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAndroidAttestation {
    pub leaf_serial_number: Vec<u8>,
    pub key_description: AndroidKeyDescription,
    pub chain_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestationError {
    #[error("cadeia de certificados X.509 vazia ou incompleta (mínimo 2 certificados)")]
    IncompleteChain,
    #[error("falha ao decodificar certificado X.509 DER no índice {index}: {reason}")]
    InvalidCertificateDer { index: usize, reason: String },
    #[error("certificado revogado na lista de revogação do Google (índice {index})")]
    RevokedCertificate { index: usize },
    #[error("certificado X.509 expirado ou ainda não válido no índice {index}")]
    CertificateValidityError { index: usize },
    #[error("assinatura X.509 inválida no índice {index}: {reason}")]
    InvalidSignature { index: usize, reason: String },
    #[error("certificado raiz não pertence às raízes confiáveis do Google Hardware Attestation")]
    UntrustedRoot,
    #[error("extensão ASN.1 Android KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17) ausente no certificado folha")]
    MissingKeyDescriptionExtension,
    #[error("extensão ASN.1 KeyDescription malformada: {reason}")]
    MalformedKeyDescription { reason: String },
    #[error("nível de segurança StrongBox obrigatório; observado attestation={attestation:?}, keymint={keymint:?}")]
    StrongBoxRequired {
        attestation: SecurityLevel,
        keymint: SecurityLevel,
    },
    #[error("Verified Boot GREEN obrigatório com bootloader bloqueado (state={state:?}, locked={device_locked})")]
    VerifiedBootViolation {
        state: VerifiedBootState,
        device_locked: bool,
    },
    #[error("verified_boot_key não corresponde ao valor esperado pela política")]
    VerifiedBootKeyMismatch,
    #[error("os_patch_level {observed} abaixo do mínimo exigido {minimum}")]
    OsPatchLevelTooOld { observed: u32, minimum: u32 },
}

pub struct TitanM2AttestationBinding;

impl TitanM2AttestationBinding {
    /// Computes device_attestation_hash = H(attestation_blob || first_wer_nonce || app_measurement)
    pub fn compute_device_attestation_hash(
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
    ) -> Digest32 {
        let mut data = Vec::new();
        data.extend_from_slice(attestation_blob);
        data.extend_from_slice(&first_wer_nonce.to_be_bytes());
        data.extend_from_slice(app_measurement.as_bytes());
        arkhe_core::hash_blake3(&data)
    }

    pub fn verify_binding(
        expected_hash: &Digest32,
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
    ) -> bool {
        let computed = Self::compute_device_attestation_hash(
            attestation_blob,
            first_wer_nonce,
            app_measurement,
        );
        computed == *expected_hash
    }

    /// Validates a full Android KeyMint/Titan M2 X.509 attestation certificate chain
    /// `[leaf, intermediate..., root]` against a pinned [`GoogleAttestationPolicy`]:
    /// 1. Parses every DER certificate and checks revocation against Google CRL serials.
    /// 2. Checks validity timestamps (when `policy.now_unix_secs` is set).
    /// 3. Cryptographically verifies ECDSA P-256 signatures from leaf up to a pinned root CA.
    /// 4. Parses the ASN.1 DER `KeyDescription` extension (`1.3.6.1.4.1.11129.2.1.17`)
    ///    and enforces StrongBox, `verified_boot_state`, `verified_boot_key`, and `os_patch_level`.
    pub fn verify_x509_chain(
        cert_chain_der: &[Vec<u8>],
        policy: &GoogleAttestationPolicy,
    ) -> Result<VerifiedAndroidAttestation, AttestationError> {
        if cert_chain_der.len() < 2 {
            return Err(AttestationError::IncompleteChain);
        }
        if policy.trusted_root_certs_der.is_empty() {
            return Err(AttestationError::UntrustedRoot);
        }

        let mut certs = Vec::with_capacity(cert_chain_der.len());
        for (index, raw) in cert_chain_der.iter().enumerate() {
            let cert = Certificate::from_der(raw).map_err(|e| {
                AttestationError::InvalidCertificateDer {
                    index,
                    reason: e.to_string(),
                }
            })?;
            certs.push(cert);
        }

        // 1. Revocation list check and optional validity window check
        for (index, cert) in certs.iter().enumerate() {
            let serial = cert.tbs_certificate().serial_number().as_bytes();
            if policy
                .revoked_serial_numbers
                .iter()
                .any(|rev| rev.as_slice() == serial)
            {
                return Err(AttestationError::RevokedCertificate { index });
            }

            if let Some(now) = policy.now_unix_secs {
                let not_before = cert
                    .tbs_certificate()
                    .validity()
                    .not_before
                    .to_unix_duration()
                    .as_secs();
                let not_after = cert
                    .tbs_certificate()
                    .validity()
                    .not_after
                    .to_unix_duration()
                    .as_secs();
                if now < not_before || now > not_after {
                    return Err(AttestationError::CertificateValidityError { index });
                }
            }
        }

        // 2. Pin root certificate against Google Hardware Attestation trusted roots
        let root_der = cert_chain_der.last().expect("chain len >= 2");
        if !policy
            .trusted_root_certs_der
            .iter()
            .any(|trusted| trusted == root_der)
        {
            return Err(AttestationError::UntrustedRoot);
        }

        // 3. Cryptographically verify ECDSA P-256 signature chain (child signed by parent, root self-signed)
        for i in 0..certs.len() {
            let child = &certs[i];
            let issuer = if i + 1 < certs.len() {
                &certs[i + 1]
            } else {
                &certs[i]
            };

            if child.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
                return Err(AttestationError::InvalidSignature {
                    index: i,
                    reason: "issuer DN não corresponde ao subject DN do certificado pai".into(),
                });
            }

            verify_cert_signature_p256(child, issuer, i)?;
        }

        // 4. Parse ASN.1 KeyDescription extension from leaf certificate
        let leaf = &certs[0];
        let target_oid = der::asn1::ObjectIdentifier::new_unwrap(ANDROID_KEY_ATTESTATION_OID);
        let ext = leaf
            .tbs_certificate()
            .extensions()
            .as_ref()
            .and_then(|exts| exts.iter().find(|e| e.extn_id == target_oid))
            .ok_or(AttestationError::MissingKeyDescriptionExtension)?;

        let key_desc = parse_android_key_description(ext.extn_value.as_bytes())?;

        // 5. Enforce hardware & boot policy
        if policy.require_strongbox
            && (key_desc.attestation_security_level != SecurityLevel::StrongBox
                || key_desc.keymint_security_level != SecurityLevel::StrongBox)
        {
            return Err(AttestationError::StrongBoxRequired {
                attestation: key_desc.attestation_security_level,
                keymint: key_desc.keymint_security_level,
            });
        }

        if policy.require_verified_boot_green
            && (key_desc.verified_boot_state != VerifiedBootState::Verified
                || !key_desc.device_locked)
        {
            return Err(AttestationError::VerifiedBootViolation {
                state: key_desc.verified_boot_state,
                device_locked: key_desc.device_locked,
            });
        }

        if let Some(expected_vbk) = policy.expected_verified_boot_key {
            if key_desc.verified_boot_key != expected_vbk {
                return Err(AttestationError::VerifiedBootKeyMismatch);
            }
        }

        if key_desc.os_patch_level < policy.min_os_patch_level {
            return Err(AttestationError::OsPatchLevelTooOld {
                observed: key_desc.os_patch_level,
                minimum: policy.min_os_patch_level,
            });
        }

        Ok(VerifiedAndroidAttestation {
            leaf_serial_number: leaf.tbs_certificate().serial_number().as_bytes().to_vec(),
            key_description: key_desc,
            chain_len: certs.len(),
        })
    }
}

fn verify_cert_signature_p256(
    child: &Certificate,
    issuer: &Certificate,
    index: usize,
) -> Result<(), AttestationError> {
    let spki_bytes = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    let verifying_key = P256VerifyingKey::from_sec1_bytes(spki_bytes).map_err(|e| {
        AttestationError::InvalidSignature {
            index,
            reason: format!("chave pública P-256 do emissor inválida: {e}"),
        }
    })?;

    let tbs_der =
        child
            .tbs_certificate()
            .to_der()
            .map_err(|e| AttestationError::InvalidSignature {
                index,
                reason: format!("falha ao serializar TBS: {e}"),
            })?;

    let sig_bytes = child.signature().raw_bytes();
    let signature =
        P256Signature::from_der(sig_bytes).map_err(|e| AttestationError::InvalidSignature {
            index,
            reason: format!("assinatura ECDSA DER inválida: {e}"),
        })?;

    verifying_key
        .verify(&tbs_der, &signature)
        .map_err(|e| AttestationError::InvalidSignature {
            index,
            reason: format!("verificação ECDSA P-256 falhou: {e}"),
        })
}

/// Minimal, panic-free ASN.1 DER TLV reader for Android Key Attestation `KeyDescription`.
fn read_tlv<'a>(input: &'a [u8]) -> Result<(u8, u32, &'a [u8], &'a [u8]), AttestationError> {
    if input.is_empty() {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "fim inesperado de entrada DER".into(),
        });
    }
    let first = input[0];
    let class_and_constructed = first & 0xE0;
    let mut pos = 1usize;
    let tag_num: u32 = if (first & 0x1F) == 0x1F {
        // High-tag-number form (used for tags >= 31, e.g. [704] and [706])
        let mut num: u32 = 0;
        loop {
            if pos >= input.len() {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "tag ASN.1 multi-byte truncada".into(),
                });
            }
            let b = input[pos];
            pos += 1;
            num = num
                .checked_shl(7)
                .ok_or_else(|| AttestationError::MalformedKeyDescription {
                    reason: "overflow de tag ASN.1".into(),
                })?
                | u32::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        num
    } else {
        u32::from(first & 0x1F)
    };

    if pos >= input.len() {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "comprimento ASN.1 truncado".into(),
        });
    }
    let len_byte = input[pos];
    pos += 1;
    let len: usize = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || pos + num_bytes > input.len() {
            return Err(AttestationError::MalformedKeyDescription {
                reason: "comprimento ASN.1 inválido".into(),
            });
        }
        let mut l = 0usize;
        for &b in &input[pos..pos + num_bytes] {
            l = (l << 8) | usize::from(b);
        }
        pos += num_bytes;
        l
    };

    if pos + len > input.len() {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "valor ASN.1 truncado".into(),
        });
    }
    Ok((
        class_and_constructed,
        tag_num,
        &input[pos..pos + len],
        &input[pos + len..],
    ))
}

fn parse_asn1_u64(bytes: &[u8]) -> Result<u64, AttestationError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "INTEGER ASN.1 fora do intervalo u64".into(),
        });
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

/// Parses the Google Android Key Attestation `KeyDescription` ASN.1 DER structure.
pub fn parse_android_key_description(der_bytes: &[u8]) -> Result<AndroidKeyDescription, AttestationError> {
    let (cls, tag, mut seq, rest) = read_tlv(der_bytes)?;
    if cls != 0x20 || tag != 16 || !rest.is_empty() {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "KeyDescription deve ser uma SEQUENCE ASN.1".into(),
        });
    }

    // 1. attestationVersion INTEGER
    let (_, t1, v1, r1) = read_tlv(seq)?;
    if t1 != 2 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado INTEGER para attestationVersion".into(),
        });
    }
    let attestation_version = parse_asn1_u64(v1)?;
    seq = r1;

    // 2. attestationSecurityLevel ENUMERATED
    let (_, t2, v2, r2) = read_tlv(seq)?;
    if t2 != 10 || v2.len() != 1 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado ENUMERATED para attestationSecurityLevel".into(),
        });
    }
    let attestation_security_level = SecurityLevel::from_u8(v2[0]).ok_or_else(|| {
        AttestationError::MalformedKeyDescription {
            reason: format!("attestationSecurityLevel desconhecido: {}", v2[0]),
        }
    })?;
    seq = r2;

    // 3. keyMintVersion INTEGER
    let (_, t3, v3, r3) = read_tlv(seq)?;
    if t3 != 2 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado INTEGER para keyMintVersion".into(),
        });
    }
    let keymint_version = parse_asn1_u64(v3)?;
    seq = r3;

    // 4. keyMintSecurityLevel ENUMERATED
    let (_, t4, v4, r4) = read_tlv(seq)?;
    if t4 != 10 || v4.len() != 1 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado ENUMERATED para keyMintSecurityLevel".into(),
        });
    }
    let keymint_security_level = SecurityLevel::from_u8(v4[0]).ok_or_else(|| {
        AttestationError::MalformedKeyDescription {
            reason: format!("keyMintSecurityLevel desconhecido: {}", v4[0]),
        }
    })?;
    seq = r4;

    // 5. attestationChallenge OCTET STRING
    let (_, t5, v5, r5) = read_tlv(seq)?;
    if t5 != 4 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado OCTET STRING para attestationChallenge".into(),
        });
    }
    let attestation_challenge = v5.to_vec();
    seq = r5;

    // 6. uniqueId OCTET STRING
    let (_, t6, _, r6) = read_tlv(seq)?;
    if t6 != 4 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado OCTET STRING para uniqueId".into(),
        });
    }
    seq = r6;

    // 7. softwareEnforced AuthorizationList (SEQUENCE)
    let (_, t7, _, r7) = read_tlv(seq)?;
    if t7 != 16 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado SEQUENCE para softwareEnforced".into(),
        });
    }
    seq = r7;

    // 8. hardwareEnforced (teeEnforced) AuthorizationList (SEQUENCE)
    let (_, t8, mut hw_list, _) = read_tlv(seq)?;
    if t8 != 16 {
        return Err(AttestationError::MalformedKeyDescription {
            reason: "esperado SEQUENCE para hardwareEnforced".into(),
        });
    }

    let mut verified_boot_state: Option<VerifiedBootState> = None;
    let mut verified_boot_key: Option<Digest32> = None;
    let mut device_locked: Option<bool> = None;
    let mut os_patch_level: Option<u32> = None;

    while !hw_list.is_empty() {
        let (item_cls, item_tag, item_val, next) = read_tlv(hw_list)?;
        hw_list = next;
        // Context-specific constructed EXPLICIT tags in AuthorizationList
        if item_cls == 0xA0 && item_tag == 704 {
            // RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }
            let (_, rot_tag, mut rot_seq, _) = read_tlv(item_val)?;
            if rot_tag != 16 {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "RootOfTrust deve ser SEQUENCE".into(),
                });
            }
            let (_, k_tag, k_val, rot_r1) = read_tlv(rot_seq)?;
            if k_tag != 4 || k_val.len() != 32 {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "verifiedBootKey deve ser OCTET STRING de 32 bytes".into(),
                });
            }
            let mut key_arr = [0u8; 32];
            key_arr.copy_from_slice(k_val);
            verified_boot_key = Some(Digest32(key_arr));
            rot_seq = rot_r1;

            let (_, l_tag, l_val, rot_r2) = read_tlv(rot_seq)?;
            if l_tag != 1 || l_val.len() != 1 {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "deviceLocked deve ser BOOLEAN".into(),
                });
            }
            device_locked = Some(l_val[0] != 0);
            rot_seq = rot_r2;

            let (_, s_tag, s_val, _) = read_tlv(rot_seq)?;
            if s_tag != 10 || s_val.len() != 1 {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "verifiedBootState deve ser ENUMERATED".into(),
                });
            }
            verified_boot_state = Some(VerifiedBootState::from_u8(s_val[0]).ok_or_else(|| {
                AttestationError::MalformedKeyDescription {
                    reason: format!("verifiedBootState desconhecido: {}", s_val[0]),
                }
            })?);
        } else if item_cls == 0xA0 && item_tag == 706 {
            let (_, p_tag, p_val, _) = read_tlv(item_val)?;
            if p_tag != 2 {
                return Err(AttestationError::MalformedKeyDescription {
                    reason: "osPatchLevel deve ser INTEGER".into(),
                });
            }
            let patch = parse_asn1_u64(p_val)?;
            os_patch_level = Some(u32::try_from(patch).map_err(|_| {
                AttestationError::MalformedKeyDescription {
                    reason: "osPatchLevel excede u32".into(),
                }
            })?);
        }
    }

    Ok(AndroidKeyDescription {
        attestation_version,
        attestation_security_level,
        keymint_version,
        keymint_security_level,
        attestation_challenge,
        verified_boot_state: verified_boot_state.ok_or_else(|| {
            AttestationError::MalformedKeyDescription {
                reason: "RootOfTrust.verifiedBootState ausente".into(),
            }
        })?,
        verified_boot_key: verified_boot_key.ok_or_else(|| {
            AttestationError::MalformedKeyDescription {
                reason: "RootOfTrust.verifiedBootKey ausente".into(),
            }
        })?,
        device_locked: device_locked.ok_or_else(|| {
            AttestationError::MalformedKeyDescription {
                reason: "RootOfTrust.deviceLocked ausente".into(),
            }
        })?,
        os_patch_level: os_patch_level.ok_or_else(|| {
            AttestationError::MalformedKeyDescription {
                reason: "osPatchLevel ausente".into(),
            }
        })?,
    })
}

/// Encodes an [`AndroidKeyDescription`] into ASN.1 DER format suitable for embedding in
/// X.509 extension `1.3.6.1.4.1.11129.2.1.17`.
pub fn encode_android_key_description(desc: &AndroidKeyDescription) -> Vec<u8> {
    fn encode_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
    }

    fn encode_tlv(tag_bytes: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(tag_bytes.len() + 3 + value.len());
        out.extend_from_slice(tag_bytes);
        encode_len(value.len(), &mut out);
        out.extend_from_slice(value);
        out
    }

    fn encode_u64_int(v: u64) -> Vec<u8> {
        let raw = v.to_be_bytes();
        let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(7);
        let mut slice = raw[first_nz..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        encode_tlv(&[0x02], &slice)
    }

    fn encode_high_ctx_tag(tag_num: u32, inner: &[u8]) -> Vec<u8> {
        let mut tag_bytes = vec![0xBF]; // context-specific (0x80) | constructed (0x20) | high-tag (0x1F)
        let mut parts = Vec::new();
        let mut n = tag_num;
        parts.push((n & 0x7F) as u8);
        n >>= 7;
        while n > 0 {
            parts.push(((n & 0x7F) as u8) | 0x80);
            n >>= 7;
        }
        parts.reverse();
        tag_bytes.extend_from_slice(&parts);
        encode_tlv(&tag_bytes, inner)
    }

    // RootOfTrust [704]
    let mut rot_body = Vec::new();
    rot_body.extend_from_slice(&encode_tlv(&[0x04], desc.verified_boot_key.as_bytes()));
    rot_body.extend_from_slice(&encode_tlv(
        &[0x01],
        &[if desc.device_locked { 0xFF } else { 0x00 }],
    ));
    rot_body.extend_from_slice(&encode_tlv(&[0x0A], &[desc.verified_boot_state as u8]));
    let rot_seq = encode_tlv(&[0x30], &rot_body);
    let rot_tagged = encode_high_ctx_tag(704, &rot_seq);

    // osPatchLevel [706]
    let patch_int = encode_u64_int(u64::from(desc.os_patch_level));
    let patch_tagged = encode_high_ctx_tag(706, &patch_int);

    let mut hw_body = Vec::new();
    hw_body.extend_from_slice(&rot_tagged);
    hw_body.extend_from_slice(&patch_tagged);
    let hw_seq = encode_tlv(&[0x30], &hw_body);

    let mut seq_body = Vec::new();
    seq_body.extend_from_slice(&encode_u64_int(desc.attestation_version));
    seq_body.extend_from_slice(&encode_tlv(
        &[0x0A],
        &[desc.attestation_security_level as u8],
    ));
    seq_body.extend_from_slice(&encode_u64_int(desc.keymint_version));
    seq_body.extend_from_slice(&encode_tlv(&[0x0A], &[desc.keymint_security_level as u8]));
    seq_body.extend_from_slice(&encode_tlv(&[0x04], &desc.attestation_challenge));
    seq_body.extend_from_slice(&encode_tlv(&[0x04], &[])); // uniqueId
    seq_body.extend_from_slice(&encode_tlv(&[0x30], &[])); // softwareEnforced
    seq_body.extend_from_slice(&hw_seq); // hardwareEnforced

    encode_tlv(&[0x30], &seq_body)
}

/// Generates a real cryptographically signed ECDSA P-256 3-cert X.509 attestation chain
/// `[leaf_der, intermediate_der, root_der]` with an embedded ASN.1 `KeyDescription` extension.
/// Useful for deterministic tests and offline PKI fixtures without requiring physical Titan M2 hardware.
pub fn build_signed_attestation_chain(
    key_desc: &AndroidKeyDescription,
    leaf_serial: &[u8],
) -> (Vec<Vec<u8>>, Vec<u8>) {
    use der::asn1::{BitString, ObjectIdentifier, OctetString, UtcTime};
    use p256::ecdsa::{signature::Signer as _, SigningKey as P256SigningKey};
    use rand::RngCore;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use std::time::Duration;
    use x509_cert::ext::Extension;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::{Time, Validity};

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(tag);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push(((body.len() >> 8) & 0xFF) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    let mut rng = rand::rngs::OsRng;
    let mut gen_p256 = || -> P256SigningKey {
        loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            if let Ok(sk) = P256SigningKey::from_slice(&bytes) {
                return sk;
            }
        }
    };
    let root_sk = gen_p256();
    let inter_sk = gen_p256();
    let leaf_sk = gen_p256();

    let ecdsa_sha256_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    let ec_pub_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    let secp256r1_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

    let sig_alg = AlgorithmIdentifierOwned {
        oid: ecdsa_sha256_oid,
        parameters: None,
    };
    let sig_alg_der = sig_alg.to_der().unwrap();

    let make_spki_der = |sk: &P256SigningKey| -> Vec<u8> {
        let vk = sk.verifying_key();
        let encoded = vk.to_sec1_point(false);
        SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ec_pub_oid,
                parameters: Some(der::Any::encode_from(&secp256r1_oid).unwrap()),
            },
            subject_public_key: BitString::from_bytes(encoded.as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    };

    let validity_der = Validity::<x509_cert::certificate::Rfc5280>::new(
        Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap()),
        Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_900_000_000)).unwrap()),
    )
    .to_der()
    .unwrap();

    let sign_cert = |serial_bytes: &[u8],
                     issuer_cn: &str,
                     subject_cn: &str,
                     subject_sk: &P256SigningKey,
                     issuer_sk: &P256SigningKey,
                     extensions: Option<Vec<Extension>>|
     -> Vec<u8> {
        let mut tbs_body = Vec::new();
        // [0] EXPLICIT Version v3 (INTEGER 2)
        tbs_body.extend_from_slice(&der_wrap(0xA0, &[0x02, 0x01, 0x02]));
        // serialNumber
        tbs_body.extend_from_slice(
            &SerialNumber::<x509_cert::certificate::Rfc5280>::new(serial_bytes)
                .unwrap()
                .to_der()
                .unwrap(),
        );
        // signature AlgorithmIdentifier
        tbs_body.extend_from_slice(&sig_alg_der);
        // issuer Name
        tbs_body.extend_from_slice(&Name::from_str(issuer_cn).unwrap().to_der().unwrap());
        // validity
        tbs_body.extend_from_slice(&validity_der);
        // subject Name
        tbs_body.extend_from_slice(&Name::from_str(subject_cn).unwrap().to_der().unwrap());
        // subjectPublicKeyInfo
        tbs_body.extend_from_slice(&make_spki_der(subject_sk));
        // [3] EXPLICIT Extensions
        if let Some(exts) = extensions {
            let mut exts_body = Vec::new();
            for ext in exts {
                exts_body.extend_from_slice(&ext.to_der().unwrap());
            }
            let exts_seq = der_wrap(0x30, &exts_body);
            tbs_body.extend_from_slice(&der_wrap(0xA3, &exts_seq));
        }

        let tbs_der = der_wrap(0x30, &tbs_body);
        let sig: P256Signature = issuer_sk.sign(&tbs_der);
        let sig_bitstring = BitString::from_bytes(sig.to_der().as_bytes())
            .unwrap()
            .to_der()
            .unwrap();

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&sig_alg_der);
        cert_body.extend_from_slice(&sig_bitstring);
        der_wrap(0x30, &cert_body)
    };

    let root_der = sign_cert(
        &[0x01],
        "CN=Google Hardware Attestation Root",
        "CN=Google Hardware Attestation Root",
        &root_sk,
        &root_sk,
        None,
    );
    let inter_der = sign_cert(
        &[0x02],
        "CN=Google Hardware Attestation Root",
        "CN=Titan M2 StrongBox Intermediate",
        &inter_sk,
        &root_sk,
        None,
    );

    let key_desc_der = encode_android_key_description(key_desc);
    let leaf_ext = Extension {
        extn_id: ObjectIdentifier::new_unwrap(ANDROID_KEY_ATTESTATION_OID),
        critical: false,
        extn_value: OctetString::new(key_desc_der).unwrap(),
    };
    let leaf_der = sign_cert(
        leaf_serial,
        "CN=Titan M2 StrongBox Intermediate",
        "CN=Android Keystore Key",
        &leaf_sk,
        &inter_sk,
        Some(vec![leaf_ext]),
    );

    (vec![leaf_der, inter_der, root_der.clone()], root_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_titan_m2_binding() {
        let blob = b"TITAN-M2-KEYMINT-QUOTE";
        let nonce = 1001u64;
        let app_meas = arkhe_core::hash_blake3(b"apk_signature_sha256");

        let hash =
            TitanM2AttestationBinding::compute_device_attestation_hash(blob, nonce, &app_meas);
        assert!(TitanM2AttestationBinding::verify_binding(
            &hash, blob, nonce, &app_meas
        ));
        assert!(!TitanM2AttestationBinding::verify_binding(
            &hash,
            b"wrong_quote",
            nonce,
            &app_meas
        ));
    }

    #[test]
    fn test_x509_chain_revocation_and_key_description_validation() {
        let vbk = arkhe_core::hash_blake3(b"pixel9-verified-boot-key");
        let desc = AndroidKeyDescription {
            attestation_version: 300,
            attestation_security_level: SecurityLevel::StrongBox,
            keymint_version: 300,
            keymint_security_level: SecurityLevel::StrongBox,
            attestation_challenge: b"arkhe-challenge-1".to_vec(),
            verified_boot_state: VerifiedBootState::Verified,
            verified_boot_key: vbk,
            device_locked: true,
            os_patch_level: 202612,
        };

        let (chain, root_der) = build_signed_attestation_chain(&desc, &[0x10, 0x20, 0x30]);
        let mut policy = GoogleAttestationPolicy::strict(vec![root_der.clone()], 202601);
        policy.expected_verified_boot_key = Some(vbk);
        policy.now_unix_secs = Some(1_770_000_000);

        // 1. Valid chain passes
        let verified = TitanM2AttestationBinding::verify_x509_chain(&chain, &policy)
            .expect("valid StrongBox X.509 chain must pass");
        assert_eq!(verified.chain_len, 3);
        assert_eq!(verified.key_description.os_patch_level, 202612);
        assert_eq!(verified.key_description.verified_boot_key, vbk);

        // 2. Revoked leaf serial number rejected
        let mut revoked_policy = policy.clone();
        revoked_policy.revoked_serial_numbers = vec![vec![0x10, 0x20, 0x30]];
        assert_eq!(
            TitanM2AttestationBinding::verify_x509_chain(&chain, &revoked_policy),
            Err(AttestationError::RevokedCertificate { index: 0 })
        );

        // 3. Untrusted root rejected
        let wrong_root_policy = GoogleAttestationPolicy::strict(vec![b"other-root".to_vec()], 202601);
        assert_eq!(
            TitanM2AttestationBinding::verify_x509_chain(&chain, &wrong_root_policy),
            Err(AttestationError::UntrustedRoot)
        );

        // 4. Software-only security level rejected when StrongBox required
        let mut sw_desc = desc.clone();
        sw_desc.keymint_security_level = SecurityLevel::Software;
        let (sw_chain, sw_root) = build_signed_attestation_chain(&sw_desc, &[0x11]);
        let sw_policy = GoogleAttestationPolicy::strict(vec![sw_root], 202601);
        assert!(matches!(
            TitanM2AttestationBinding::verify_x509_chain(&sw_chain, &sw_policy),
            Err(AttestationError::StrongBoxRequired { .. })
        ));

        // 5. Unlocked / Unverified boot state rejected
        let mut unlocked_desc = desc.clone();
        unlocked_desc.device_locked = false;
        let (ul_chain, ul_root) = build_signed_attestation_chain(&unlocked_desc, &[0x12]);
        let ul_policy = GoogleAttestationPolicy::strict(vec![ul_root], 202601);
        assert!(matches!(
            TitanM2AttestationBinding::verify_x509_chain(&ul_chain, &ul_policy),
            Err(AttestationError::VerifiedBootViolation { .. })
        ));

        // 6. Outdated OS patch level rejected
        let mut old_patch_policy = policy.clone();
        old_patch_policy.min_os_patch_level = 202701;
        assert_eq!(
            TitanM2AttestationBinding::verify_x509_chain(&chain, &old_patch_policy),
            Err(AttestationError::OsPatchLevelTooOld {
                observed: 202612,
                minimum: 202701,
            })
        );
    }
}
