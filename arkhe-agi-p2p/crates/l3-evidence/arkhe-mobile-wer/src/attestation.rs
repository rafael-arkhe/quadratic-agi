use arkhe_core::Digest32;
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode, Reader, SliceReader};
use ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x509_cert::Certificate;

/// OID oficial da extensão Android KeyMint / Key Attestation (`1.3.6.1.4.1.11129.2.1.17`).
pub const KEYMINT_ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    pub attestation_blob: Vec<u8>,
    pub verified_boot_state: String, // e.g., "VERIFIED_GREEN"
    pub verified_boot_key: Digest32,
    pub os_patch_level: u32,
}

/// Política de verificação da cadeia X.509 KeyMint / Titan M2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TitanM2Policy {
    /// Certificados raiz confiáveis em formato X.509 DER. Lista vazia falha de forma fechada.
    pub trusted_root_certs_der: Vec<Vec<u8>>,
    /// Estados `verified_boot_state` aceitos (ex.: `["VERIFIED_GREEN"]`).
    pub allowed_verified_boot_states: Vec<String>,
    /// Quando verdadeiro, exige `device_locked == true` no `RootOfTrust` do KeyMint.
    pub require_device_locked: bool,
    /// Sobrescrita opcional do `attestationChallenge` esperado.
    /// Quando `None`, exige `compute_attestation_challenge(first_wer_nonce, app_measurement)`.
    #[serde(default)]
    pub expected_challenge: Option<Vec<u8>>,
}

impl TitanM2Policy {
    /// Política estrita padrão: exige raiz confiável explícita, boot `VERIFIED_GREEN` e dispositivo travado.
    pub fn strict(trusted_root_certs_der: Vec<Vec<u8>>) -> Self {
        Self {
            trusted_root_certs_der,
            allowed_verified_boot_states: vec!["VERIFIED_GREEN".to_string()],
            require_device_locked: true,
            expected_challenge: None,
        }
    }
}

impl Default for TitanM2Policy {
    fn default() -> Self {
        Self::strict(Vec::new())
    }
}

/// Metadados extraídos e verificados de uma cadeia X.509 KeyMint / Titan M2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTitanM2Attestation {
    pub attestation_challenge: Vec<u8>,
    pub verified_boot_state: String,
    pub device_locked: bool,
    pub verified_boot_key: Vec<u8>,
    pub chain_len: usize,
}

/// Erros fail-closed retornados pela verificação de vínculo Titan M2 / KeyMint.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TitanM2Error {
    #[error("nenhum certificado raiz confiável Titan M2 configurado; falhando de forma fechada")]
    NoTrustedRoots,
    #[error("blob de atestação Titan M2 vazio")]
    EmptyAttestationBlob,
    #[error("hash de atestação do dispositivo não corresponde ao blob, nonce e medição do app")]
    DeviceHashMismatch,
    #[error("falha ao decodificar cadeia X.509 DER: {0}")]
    InvalidCertificateChain(String),
    #[error("assinatura X.509 inválida na cadeia de certificação: {0}")]
    InvalidCertificateSignature(String),
    #[error("cadeia X.509 não está ancorada em nenhum certificado raiz confiável")]
    UntrustedRoot,
    #[error("extensão Android KeyMint (1.3.6.1.4.1.11129.2.1.17) ausente no certificado folha")]
    MissingKeyMintExtension,
    #[error("extensão Android KeyMint malformada: {0}")]
    MalformedKeyMintExtension(String),
    #[error("attestationChallenge ausente ou divergente do esperado")]
    ChallengeMismatch,
    #[error("estado de boot verificado '{state}' rejeitado pela política")]
    DisallowedBootState { state: String },
    #[error("dispositivo desbloqueado rejeitado pela política Titan M2")]
    DeviceUnlocked,
}

pub struct TitanM2AttestationBinding;

impl TitanM2AttestationBinding {
    /// Calcula `device_attestation_hash = H(attestation_blob || first_wer_nonce || app_measurement)`.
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

    /// Deriva o `attestationChallenge` canônico vinculado ao nonce inicial e à medição do app.
    pub fn compute_attestation_challenge(
        first_wer_nonce: u64,
        app_measurement: &Digest32,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:TITAN-M2:CHALLENGE:v1:");
        hasher.update(&first_wer_nonce.to_be_bytes());
        hasher.update(app_measurement.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Valida a cadeia de certificados X.509 KeyMint contra as raízes confiáveis da política,
    /// extrai `attestationChallenge` e `RootOfTrust`, e só então aceita o hash de dispositivo.
    pub fn verify_binding_detailed(
        expected_hash: &Digest32,
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
        policy: &TitanM2Policy,
    ) -> Result<VerifiedTitanM2Attestation, TitanM2Error> {
        if policy.trusted_root_certs_der.is_empty() {
            return Err(TitanM2Error::NoTrustedRoots);
        }
        if attestation_blob.is_empty() {
            return Err(TitanM2Error::EmptyAttestationBlob);
        }

        // 1. Parse concatenated DER X.509 certificate chain (leaf first)
        let chain = parse_der_certificate_chain(attestation_blob)?;
        if chain.is_empty() {
            return Err(TitanM2Error::InvalidCertificateChain(
                "cadeia vazia".to_string(),
            ));
        }

        // 2. Parse trusted root certificates
        let mut trusted_roots = Vec::with_capacity(policy.trusted_root_certs_der.len());
        for root_der in &policy.trusted_root_certs_der {
            let root = Certificate::from_der(root_der)
                .map_err(|e| TitanM2Error::InvalidCertificateChain(e.to_string()))?;
            trusted_roots.push((root_der.as_slice(), root));
        }

        // 3. Cryptographically verify each link in the chain (leaf -> ... -> top)
        for pair in chain.windows(2) {
            verify_cert_signed_by(&pair[0], &pair[1])?;
        }

        // 4. Verify top certificate anchors into a trusted root CA
        let top = chain.last().expect("chain non-empty");
        let anchored = trusted_roots
            .iter()
            .any(|(_root_der, root_cert)| verify_cert_signed_by(top, root_cert).is_ok());
        if !anchored {
            return Err(TitanM2Error::UntrustedRoot);
        }

        // 5. Extract and validate KeyMint extension (1.3.6.1.4.1.11129.2.1.17) on leaf certificate
        let leaf = &chain[0];
        let keymint_oid = ObjectIdentifier::new_unwrap(KEYMINT_ATTESTATION_OID);
        let ext = leaf
            .tbs_certificate()
            .extensions()
            .and_then(|exts| exts.iter().find(|e| e.extn_id == keymint_oid))
            .ok_or(TitanM2Error::MissingKeyMintExtension)?;

        let parsed_keymint = parse_keymint_key_description(ext.extn_value.as_bytes())?;

        // 6. Validate attestationChallenge
        if parsed_keymint.attestation_challenge.is_empty() {
            return Err(TitanM2Error::ChallengeMismatch);
        }
        let expected_challenge = policy.expected_challenge.clone().unwrap_or_else(|| {
            Self::compute_attestation_challenge(first_wer_nonce, app_measurement).to_vec()
        });
        if parsed_keymint.attestation_challenge != expected_challenge {
            return Err(TitanM2Error::ChallengeMismatch);
        }

        // 7. Enforce Verified Boot state and device lock policy
        if !policy
            .allowed_verified_boot_states
            .iter()
            .any(|s| s == &parsed_keymint.verified_boot_state)
        {
            return Err(TitanM2Error::DisallowedBootState {
                state: parsed_keymint.verified_boot_state,
            });
        }
        if policy.require_device_locked && !parsed_keymint.device_locked {
            return Err(TitanM2Error::DeviceUnlocked);
        }

        // 8. Finally verify BLAKE3 device_attestation_hash binding
        let computed = Self::compute_device_attestation_hash(
            attestation_blob,
            first_wer_nonce,
            app_measurement,
        );
        if computed != *expected_hash {
            return Err(TitanM2Error::DeviceHashMismatch);
        }

        Ok(VerifiedTitanM2Attestation {
            attestation_challenge: parsed_keymint.attestation_challenge,
            verified_boot_state: parsed_keymint.verified_boot_state,
            device_locked: parsed_keymint.device_locked,
            verified_boot_key: parsed_keymint.verified_boot_key,
            chain_len: chain.len(),
        })
    }

    /// Verifica a cadeia X.509 KeyMint, o `attestationChallenge`, o `RootOfTrust` e o hash de dispositivo.
    pub fn verify_binding(
        expected_hash: &Digest32,
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
        policy: &TitanM2Policy,
    ) -> bool {
        Self::verify_binding_detailed(
            expected_hash,
            attestation_blob,
            first_wer_nonce,
            app_measurement,
            policy,
        )
        .is_ok()
    }
}

fn parse_der_certificate_chain(blob: &[u8]) -> Result<Vec<Certificate>, TitanM2Error> {
    let mut reader =
        SliceReader::new(blob).map_err(|e| TitanM2Error::InvalidCertificateChain(e.to_string()))?;
    let mut chain = Vec::new();
    while !reader.is_finished() {
        let cert = Certificate::decode(&mut reader)
            .map_err(|e| TitanM2Error::InvalidCertificateChain(e.to_string()))?;
        chain.push(cert);
    }
    Ok(chain)
}

fn verify_cert_signed_by(child: &Certificate, issuer: &Certificate) -> Result<(), TitanM2Error> {
    if child.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return Err(TitanM2Error::InvalidCertificateSignature(
            "issuer do certificado filho não corresponde ao subject do emissor".to_string(),
        ));
    }

    let pk_bytes = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    let verifying_key = VerifyingKey::from_sec1_bytes(pk_bytes)
        .map_err(|e| TitanM2Error::InvalidCertificateSignature(e.to_string()))?;

    let tbs_der = child
        .tbs_certificate()
        .to_der()
        .map_err(|e| TitanM2Error::InvalidCertificateChain(e.to_string()))?;

    let sig_bytes = child.signature().raw_bytes();
    let signature = DerSignature::from_bytes(sig_bytes)
        .map_err(|e| TitanM2Error::InvalidCertificateSignature(e.to_string()))?;

    verifying_key
        .verify(&tbs_der, &signature)
        .map_err(|e| TitanM2Error::InvalidCertificateSignature(e.to_string()))
}

struct ParsedKeyMint {
    attestation_challenge: Vec<u8>,
    verified_boot_state: String,
    device_locked: bool,
    verified_boot_key: Vec<u8>,
}

type DerTlv<'a> = (u8, u32, &'a [u8], &'a [u8]);

/// Lê um elemento TLV ASN.1 DER (incluindo tags de número alto como `[704]`).
fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, TitanM2Error> {
    if input.is_empty() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "fim inesperado de entrada DER".to_string(),
        ));
    }
    let first = input[0];
    let tag_class_and_pc = first & 0xE0;
    let mut idx = 1usize;
    let tag_num = if (first & 0x1F) == 0x1F {
        let mut num = 0u32;
        loop {
            if idx >= input.len() {
                return Err(TitanM2Error::MalformedKeyMintExtension(
                    "tag DER truncada".to_string(),
                ));
            }
            let b = input[idx];
            idx += 1;
            num = num.checked_shl(7).ok_or_else(|| {
                TitanM2Error::MalformedKeyMintExtension("overflow de tag DER".to_string())
            })? | u32::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        num
    } else {
        u32::from(first & 0x1F)
    };

    if idx >= input.len() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "comprimento DER truncado".to_string(),
        ));
    }
    let len_byte = input[idx];
    idx += 1;
    let len = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || idx + num_bytes > input.len() {
            return Err(TitanM2Error::MalformedKeyMintExtension(
                "comprimento DER inválido".to_string(),
            ));
        }
        let mut l = 0usize;
        for &b in &input[idx..idx + num_bytes] {
            l = (l << 8) | usize::from(b);
        }
        idx += num_bytes;
        l
    };

    if idx + len > input.len() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "valor DER excede o buffer".to_string(),
        ));
    }
    let value = &input[idx..idx + len];
    let rest = &input[idx + len..];
    Ok((tag_class_and_pc, tag_num, value, rest))
}

fn parse_keymint_key_description(der_bytes: &[u8]) -> Result<ParsedKeyMint, TitanM2Error> {
    let (cls, tag, mut seq, rest) = read_der_tlv(der_bytes)?;
    if cls != 0x20 || tag != 16 || !rest.is_empty() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "KeyDescription deve ser uma SEQUENCE DER".to_string(),
        ));
    }

    // 0: attestationVersion (INTEGER)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 2 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "attestationVersion deve ser INTEGER".to_string(),
        ));
    }
    seq = r;

    // 1: attestationSecurityLevel (ENUMERATED)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 10 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "attestationSecurityLevel deve ser ENUMERATED".to_string(),
        ));
    }
    seq = r;

    // 2: keyMintVersion (INTEGER)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 2 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "keyMintVersion deve ser INTEGER".to_string(),
        ));
    }
    seq = r;

    // 3: keyMintSecurityLevel (ENUMERATED)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 10 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "keyMintSecurityLevel deve ser ENUMERATED".to_string(),
        ));
    }
    seq = r;

    // 4: attestationChallenge (OCTET STRING)
    let (c, t, challenge_bytes, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 4 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "attestationChallenge deve ser OCTET STRING".to_string(),
        ));
    }
    seq = r;

    // 5: uniqueId (OCTET STRING)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x00 || t != 4 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "uniqueId deve ser OCTET STRING".to_string(),
        ));
    }
    seq = r;

    // 6: softwareEnforced (SEQUENCE)
    let (c, t, _, r) = read_der_tlv(seq)?;
    if c != 0x20 || t != 16 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "softwareEnforced deve ser SEQUENCE".to_string(),
        ));
    }
    seq = r;

    // 7: hardwareEnforced (SEQUENCE)
    let (c, t, mut hw_seq, trailing) = read_der_tlv(seq)?;
    if c != 0x20 || t != 16 || !trailing.is_empty() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "hardwareEnforced deve ser SEQUENCE".to_string(),
        ));
    }

    // Locate context-specific constructed tag [704] (RootOfTrust)
    let mut root_of_trust_bytes = None;
    while !hw_seq.is_empty() {
        let (field_cls, field_tag, field_val, next) = read_der_tlv(hw_seq)?;
        if field_cls == 0xA0 && field_tag == 704 {
            root_of_trust_bytes = Some(field_val);
            break;
        }
        hw_seq = next;
    }

    let rot_wrapper = root_of_trust_bytes.ok_or_else(|| {
        TitanM2Error::MalformedKeyMintExtension("RootOfTrust [704] ausente".to_string())
    })?;
    let (rot_cls, rot_tag, mut rot_seq, rot_rest) = read_der_tlv(rot_wrapper)?;
    if rot_cls != 0x20 || rot_tag != 16 || !rot_rest.is_empty() {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "RootOfTrust deve ser SEQUENCE".to_string(),
        ));
    }

    // verifiedBootKey (OCTET STRING)
    let (c, t, vbk, r) = read_der_tlv(rot_seq)?;
    if c != 0x00 || t != 4 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "verifiedBootKey deve ser OCTET STRING".to_string(),
        ));
    }
    rot_seq = r;

    // deviceLocked (BOOLEAN)
    let (c, t, locked_bytes, r) = read_der_tlv(rot_seq)?;
    if c != 0x00 || t != 1 || locked_bytes.len() != 1 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "deviceLocked deve ser BOOLEAN".to_string(),
        ));
    }
    let device_locked = locked_bytes[0] != 0;
    rot_seq = r;

    // verifiedBootState (ENUMERATED)
    let (c, t, state_bytes, _) = read_der_tlv(rot_seq)?;
    if c != 0x00 || t != 10 || state_bytes.len() != 1 {
        return Err(TitanM2Error::MalformedKeyMintExtension(
            "verifiedBootState deve ser ENUMERATED".to_string(),
        ));
    }
    let verified_boot_state = match state_bytes[0] {
        0 => "VERIFIED_GREEN".to_string(),
        1 => "SELF_SIGNED_YELLOW".to_string(),
        2 => "UNVERIFIED_ORANGE".to_string(),
        3 => "FAILED_RED".to_string(),
        other => format!("UNKNOWN_{other}"),
    };

    Ok(ParsedKeyMint {
        attestation_challenge: challenge_bytes.to_vec(),
        verified_boot_state,
        device_locked,
        verified_boot_key: vbk.to_vec(),
    })
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn encode_der_tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + 5 + value.len());
    out.extend_from_slice(tag);
    encode_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Constrói o valor DER da extensão Android KeyMint (`KeyDescription`).
pub fn encode_keymint_extension(
    attestation_challenge: &[u8],
    verified_boot_key: &[u8],
    device_locked: bool,
    verified_boot_state_code: u8,
) -> Vec<u8> {
    let mut rot_body = Vec::new();
    rot_body.extend_from_slice(&encode_der_tlv(&[0x04], verified_boot_key));
    rot_body.extend_from_slice(&encode_der_tlv(
        &[0x01],
        &[if device_locked { 0xFF } else { 0x00 }],
    ));
    rot_body.extend_from_slice(&encode_der_tlv(&[0x0A], &[verified_boot_state_code]));
    let rot_seq = encode_der_tlv(&[0x30], &rot_body);

    // Context-specific constructed tag [704]: 0xBF, 0x85, 0x40 (704 = (5 << 7) | 64)
    let rot_tagged = encode_der_tlv(&[0xBF, 0x85, 0x40], &rot_seq);
    let hw_enforced = encode_der_tlv(&[0x30], &rot_tagged);
    let sw_enforced = encode_der_tlv(&[0x30], &[]);

    let mut kd_body = Vec::new();
    kd_body.extend_from_slice(&encode_der_tlv(&[0x02], &[0x01, 0x2C])); // attestationVersion = 300
    kd_body.extend_from_slice(&encode_der_tlv(&[0x0A], &[0x02])); // StrongBox (2)
    kd_body.extend_from_slice(&encode_der_tlv(&[0x02], &[0x01, 0x2C])); // keyMintVersion = 300
    kd_body.extend_from_slice(&encode_der_tlv(&[0x0A], &[0x02])); // StrongBox (2)
    kd_body.extend_from_slice(&encode_der_tlv(&[0x04], attestation_challenge));
    kd_body.extend_from_slice(&encode_der_tlv(&[0x04], &[])); // uniqueId
    kd_body.extend_from_slice(&sw_enforced);
    kd_body.extend_from_slice(&hw_enforced);
    encode_der_tlv(&[0x30], &kd_body)
}

fn sign_x509_p256_cert(
    subject_cn: &str,
    issuer_cn: &str,
    serial: u8,
    subject_verifying_key: &VerifyingKey,
    issuer_signing_key: &SigningKey,
    keymint_ext_der: Option<Vec<u8>>,
) -> Vec<u8> {
    use der::asn1::{BitString, OctetString, UtcTime};
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::ext::Extension;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::{Time, Validity};

    // ECDSA with SHA-256: 1.2.840.10045.4.3.2
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let sig_alg_der = sig_alg.to_der().expect("sig_alg to_der");

    // id-ecPublicKey (1.2.840.10045.2.1) with secp256r1 (1.2.840.10045.3.1.7)
    let p256_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
            parameters: Some(der::Any::encode_from(&p256_oid).expect("p256 oid any")),
        },
        subject_public_key: BitString::from_bytes(
            subject_verifying_key.to_sec1_point(false).as_bytes(),
        )
        .expect("pk bitstring"),
    };
    let spki_der = spki.to_der().expect("spki to_der");

    let not_before = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(1_700_000_000))
            .expect("not_before"),
    );
    let not_after = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(1_900_000_000))
            .expect("not_after"),
    );
    let validity_der = Validity::<x509_cert::certificate::Rfc5280>::new(not_before, not_after)
        .to_der()
        .expect("validity to_der");

    let issuer_der = Name::from_str(&format!("CN={issuer_cn}"))
        .expect("issuer name")
        .to_der()
        .expect("issuer to_der");
    let subject_der = Name::from_str(&format!("CN={subject_cn}"))
        .expect("subject name")
        .to_der()
        .expect("subject to_der");
    let serial_der = SerialNumber::from(serial).to_der().expect("serial to_der");

    // TBSCertificate ::= SEQUENCE {
    //   version [0] EXPLICIT INTEGER { v3(2) },
    //   serialNumber CertificateSerialNumber,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   validity Validity,
    //   subject Name,
    //   subjectPublicKeyInfo SubjectPublicKeyInfo,
    //   extensions [3] EXPLICIT Extensions OPTIONAL
    // }
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&encode_der_tlv(&[0xA0], &encode_der_tlv(&[0x02], &[0x02]))); // v3
    tbs_body.extend_from_slice(&serial_der);
    tbs_body.extend_from_slice(&sig_alg_der);
    tbs_body.extend_from_slice(&issuer_der);
    tbs_body.extend_from_slice(&validity_der);
    tbs_body.extend_from_slice(&subject_der);
    tbs_body.extend_from_slice(&spki_der);

    if let Some(ext_bytes) = keymint_ext_der {
        let ext = Extension {
            extn_id: ObjectIdentifier::new_unwrap(KEYMINT_ATTESTATION_OID),
            critical: false,
            extn_value: OctetString::new(ext_bytes).expect("ext octet string"),
        };
        let ext_der = ext.to_der().expect("ext to_der");
        let exts_seq = encode_der_tlv(&[0x30], &ext_der);
        tbs_body.extend_from_slice(&encode_der_tlv(&[0xA3], &exts_seq));
    }

    let tbs_der = encode_der_tlv(&[0x30], &tbs_body);
    let sig: DerSignature = issuer_signing_key.sign(&tbs_der);
    let sig_bits_der = BitString::from_bytes(sig.as_bytes())
        .expect("sig bitstring")
        .to_der()
        .expect("sig_bits to_der");

    let mut cert_body = Vec::with_capacity(tbs_der.len() + sig_alg_der.len() + sig_bits_der.len());
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg_der);
    cert_body.extend_from_slice(&sig_bits_der);
    encode_der_tlv(&[0x30], &cert_body)
}

/// Constrói uma cadeia X.509 KeyMint P-256 válida (folha + raiz CA autoassinada) para testes e simulação.
///
/// Retorna `(attestation_blob_der, trusted_root_cert_der)`.
pub fn build_keymint_attestation_chain(
    seed: &[u8],
    attestation_challenge: &[u8],
    verified_boot_key: &[u8],
    device_locked: bool,
    verified_boot_state_code: u8,
) -> (Vec<u8>, Vec<u8>) {
    let root_seed = blake3::keyed_hash(b"ARKHE-TITAN-M2-ROOT-KEY-SEED-V01", seed);
    let leaf_seed = blake3::keyed_hash(b"ARKHE-TITAN-M2-LEAF-KEY-SEED-V01", seed);
    let root_sk = SigningKey::from_slice(root_seed.as_bytes()).expect("valid root p256 key");
    let leaf_sk = SigningKey::from_slice(leaf_seed.as_bytes()).expect("valid leaf p256 key");

    let root_cert_der = sign_x509_p256_cert(
        "Arkhe Titan M2 Root CA",
        "Arkhe Titan M2 Root CA",
        1,
        root_sk.verifying_key(),
        &root_sk,
        None,
    );

    let ext_der = encode_keymint_extension(
        attestation_challenge,
        verified_boot_key,
        device_locked,
        verified_boot_state_code,
    );
    let leaf_cert_der = sign_x509_p256_cert(
        "Arkhe Titan M2 KeyMint Leaf",
        "Arkhe Titan M2 Root CA",
        2,
        leaf_sk.verifying_key(),
        &root_sk,
        Some(ext_der),
    );

    let mut chain_der = Vec::with_capacity(leaf_cert_der.len() + root_cert_der.len());
    chain_der.extend_from_slice(&leaf_cert_der);
    chain_der.extend_from_slice(&root_cert_der);
    (chain_der, root_cert_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_titan_m2_x509_chain_valid_and_rejects_arbitrary_blobs() {
        let nonce = 1001u64;
        let app_meas = arkhe_core::hash_blake3(b"apk_signature_sha256");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (chain_der, root_der) =
            build_keymint_attestation_chain(b"pixel-9-pro", &challenge, b"boot-key-hash", true, 0);

        let hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &chain_der, nonce, &app_meas,
        );
        let policy = TitanM2Policy::strict(vec![root_der.clone()]);

        let verified = TitanM2AttestationBinding::verify_binding_detailed(
            &hash, &chain_der, nonce, &app_meas, &policy,
        )
        .expect("valid X.509 KeyMint chain should verify");
        assert_eq!(verified.attestation_challenge, challenge.to_vec());
        assert_eq!(verified.verified_boot_state, "VERIFIED_GREEN");
        assert!(verified.device_locked);
        assert_eq!(verified.chain_len, 2);

        // Arbitrary non-X.509 blob MUST be rejected even if BLAKE3 hash matches
        let arbitrary = b"TITAN-M2-KEYMINT-QUOTE";
        let arbitrary_hash =
            TitanM2AttestationBinding::compute_device_attestation_hash(arbitrary, nonce, &app_meas);
        assert!(!TitanM2AttestationBinding::verify_binding(
            &arbitrary_hash,
            arbitrary,
            nonce,
            &app_meas,
            &policy
        ));

        // Empty trusted roots MUST fail closed
        let empty_policy = TitanM2Policy::strict(vec![]);
        assert_eq!(
            TitanM2AttestationBinding::verify_binding_detailed(
                &hash,
                &chain_der,
                nonce,
                &app_meas,
                &empty_policy,
            ),
            Err(TitanM2Error::NoTrustedRoots)
        );

        // Untrusted root CA MUST be rejected
        let (_, other_root_der) =
            build_keymint_attestation_chain(b"attacker-ca", &challenge, b"boot-key", true, 0);
        let wrong_root_policy = TitanM2Policy::strict(vec![other_root_der]);
        assert_eq!(
            TitanM2AttestationBinding::verify_binding_detailed(
                &hash,
                &chain_der,
                nonce,
                &app_meas,
                &wrong_root_policy,
            ),
            Err(TitanM2Error::UntrustedRoot)
        );

        // Disallowed verified_boot_state (UNVERIFIED_ORANGE = 2) MUST be rejected
        let (orange_chain, orange_root) =
            build_keymint_attestation_chain(b"pixel-orange", &challenge, b"boot-key", true, 2);
        let orange_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &orange_chain,
            nonce,
            &app_meas,
        );
        let orange_policy = TitanM2Policy::strict(vec![orange_root]);
        assert!(matches!(
            TitanM2AttestationBinding::verify_binding_detailed(
                &orange_hash,
                &orange_chain,
                nonce,
                &app_meas,
                &orange_policy,
            ),
            Err(TitanM2Error::DisallowedBootState { .. })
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
        let wrong_root_policy =
            GoogleAttestationPolicy::strict(vec![b"other-root".to_vec()], 202601);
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
