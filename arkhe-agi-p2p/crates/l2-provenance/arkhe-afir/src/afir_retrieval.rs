//! AFiR retrieval receipt, ML-DSA-65 profile: a node's signed record that it sent
//! one request to one external data source and received one response body. The
//! sibling of the inference receipt in [`crate::receipt`] for agents that act on
//! vendor data (whitepaper v2.3 §10.1 applied to retrieval instead of inference).
//!
//! Byte layout is this repository's candidate: eight fields concatenated in
//! listing order at fixed widths, integers big-endian, 140 bytes. ML-DSA-65 signs
//! them under [`CONTEXT`], distinct from the inference receipt context so neither
//! receipt can be replayed as the other. The public key is host trust.
//!
//! A valid receipt proves the key holder signed these commitments. It does not
//! prove that the source sent the body (sources do not sign responses), that the
//! data is correct, or that `timestamp` is true.
//!
//! `request_hash` and `response_hash` are blinded (whitepaper v2.3 §11.8): both
//! are keyed BLAKE3 under a random per-receipt salt that the node keeps with the
//! stored body and never puts in the receipt. Unblinded, a receipt would let
//! anyone confirm a guessed request (`/equity/profile/AAPL`) or re-fetch a public
//! body and match it, revealing what the agent was researching. An auditor
//! handed the salt, the request and the body verifies exactly as before.

use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature};
use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 0x01;
pub const PROFILE_MLDSA65: u8 = 0x01;
pub const PAYLOAD_LEN: usize = 140;
pub const SIGNATURE_LEN: usize = 3309;
pub const SIGNED_LEN: usize = PAYLOAD_LEN + SIGNATURE_LEN;
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const CONTEXT: &[u8] = b"ARKHE_AFIR_RETRIEVAL_V1";

/// Service-signed delivery receipts (`specs/x402-delivery/v0.1`): same layout,
/// separate context so a receipt of one role never verifies as the other.
pub const DELIVERY_CONTEXT: &[u8] = b"ARKHE_AFIR_DELIVERY_V1";
pub const PAYMENT_DOMAIN: &[u8] = b"ARKHE_X402_PAYMENT_V1";
pub const SOURCE_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_SOURCE_V1";
pub const REQUEST_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_REQUEST_V1";
pub const RESPONSE_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_RESPONSE_V1";
pub const SALT_LEN: usize = 32;

/// Query keys that carry credentials; a request naming one is refused, never
/// silently stripped, so a receipt cannot be built over a URL that leaked a key.
pub const CREDENTIAL_KEYS: [&str; 4] = ["token", "apikey", "api_key", "access_token"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("o recibo assinado deve ter {SIGNED_LEN} bytes")]
    Length,
    #[error("versão de recibo não suportada")]
    Version,
    #[error("perfil de recibo não suportado")]
    Profile,
    #[error("http_status está fora do intervalo 100..=599")]
    Status,
    #[error("session_nonce não pode ser todo composto por zeros")]
    Nonce,
    #[error("chave pública ML-DSA-65 inválida")]
    PublicKey,
    #[error("assinatura ML-DSA-65 inválida")]
    Signature,
    #[error("a requisição contém credencial nos parâmetros de consulta")]
    Credential,
    #[error("a requisição não está em forma canônica")]
    RequestForm,
    #[error("sal de ofuscação ausente ou composto apenas por zeros")]
    Salt,
    #[error("o recibo não corresponde à expectativa do host: {0}")]
    Mismatch(&'static str),
}

impl Error {
    /// Stable identifier for vectors and adapters; Display text may change.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Length => "LENGTH",
            Error::Version => "VERSION",
            Error::Profile => "PROFILE",
            Error::Status => "STATUS",
            Error::Nonce => "NONCE",
            Error::PublicKey => "PUBLIC_KEY",
            Error::Signature => "SIGNATURE",
            Error::Credential => "CREDENTIAL",
            Error::RequestForm => "REQUEST_FORM",
            Error::Salt => "SALT",
            Error::Mismatch(field) => field,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub policy_id: [u8; 16],
    pub source_fp: [u8; 32],
    pub request_hash: [u8; 32],
    pub response_hash: [u8; 32],
    pub http_status: u16,
    pub session_nonce: [u8; 16],
    pub timestamp: u64,
}

impl Receipt {
    /// Canonical bytes covered by the signature.
    pub fn payload(&self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        let mut at = 0;
        for part in [
            &[VERSION, PROFILE_MLDSA65][..],
            &self.policy_id,
            &self.source_fp,
            &self.request_hash,
            &self.response_hash,
            &self.http_status.to_be_bytes(),
            &self.session_nonce,
            &self.timestamp.to_be_bytes(),
        ] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": VERSION,
            "profile": PROFILE_MLDSA65,
            "policy_id": hex::encode(self.policy_id),
            "source_fp": hex::encode(self.source_fp),
            "request_hash": hex::encode(self.request_hash),
            "response_hash": hex::encode(self.response_hash),
            "http_status": self.http_status,
            "session_nonce": hex::encode(self.session_nonce),
            "timestamp": self.timestamp,
        })
    }

    /// Structural checks only; a decoded receipt is not yet authenticated.
    pub fn decode_payload(bytes: &[u8; PAYLOAD_LEN]) -> Result<Self, Error> {
        if bytes[0] != VERSION {
            return Err(Error::Version);
        }
        if bytes[1] != PROFILE_MLDSA65 {
            return Err(Error::Profile);
        }
        let mut at = 2;
        let mut take = |n: usize| {
            let part = &bytes[at..at + n];
            at += n;
            part
        };
        let receipt = Receipt {
            policy_id: take(16).try_into().unwrap(),
            source_fp: take(32).try_into().unwrap(),
            request_hash: take(32).try_into().unwrap(),
            response_hash: take(32).try_into().unwrap(),
            http_status: u16::from_be_bytes(take(2).try_into().unwrap()),
            session_nonce: take(16).try_into().unwrap(),
            timestamp: u64::from_be_bytes(take(8).try_into().unwrap()),
        };
        if !(100..=599).contains(&receipt.http_status) {
            return Err(Error::Status);
        }
        if receipt.session_nonce == [0; 16] {
            return Err(Error::Nonce);
        }
        Ok(receipt)
    }
}

/// Length-prefixed field. A field the u32 prefix cannot express is refused, never
/// truncated: a truncated length would let two different inputs share an encoding.
fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(field.len()).map_err(|_| Error::RequestForm)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// `source_fp`: domain-separated BLAKE3 of the source base URL, e.g.
/// `https://api.eulerpool.com/api/1`. The host pins which bases it trusts.
pub fn source_fingerprint(base_url: &str) -> [u8; 32] {
    let mut out = SOURCE_DOMAIN.to_vec();
    put(&mut out, base_url.as_bytes()).expect("host-configured base URL longer than 4 GiB");
    *arkhe_core::hash_blake3(&out).as_bytes()
}

/// One request as sent, minus headers. Headers never enter the commitment, so
/// the bearer credential stays out of it by construction.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

fn check_salt(salt: &[u8; SALT_LEN]) -> Result<(), Error> {
    if *salt == [0; SALT_LEN] {
        return Err(Error::Salt);
    }
    Ok(())
}

/// `request_hash`: BLAKE3 keyed with `salt` over the domain tag, then
/// length-prefixed (u32 BE) method, path, pair count, each query pair sorted
/// bytewise by (key, value), and body. Fail-closed on a zero salt, credential
/// keys and non-canonical method or path.
pub fn request_hash(salt: &[u8; SALT_LEN], request: &Request<'_>) -> Result<[u8; 32], Error> {
    check_salt(salt)?;
    let method_ok =
        !request.method.is_empty() && request.method.bytes().all(|b| b.is_ascii_uppercase());
    let path_ok = request.path.starts_with('/')
        && !request.path.contains(['?', '#'])
        && !request.path.split('/').any(|s| s == "." || s == "..");
    if !method_ok || !path_ok {
        return Err(Error::RequestForm);
    }
    if request
        .query
        .iter()
        .any(|(k, _)| CREDENTIAL_KEYS.contains(&k.to_ascii_lowercase().as_str()))
    {
        return Err(Error::Credential);
    }
    let mut pairs = request.query.to_vec();
    pairs.sort_unstable_by(|a, b| {
        (a.0.as_bytes(), a.1.as_bytes()).cmp(&(b.0.as_bytes(), b.1.as_bytes()))
    });
    let mut out = REQUEST_DOMAIN.to_vec();
    put(&mut out, request.method.as_bytes())?;
    put(&mut out, request.path.as_bytes())?;
    let count = u32::try_from(pairs.len()).map_err(|_| Error::RequestForm)?;
    out.extend_from_slice(&count.to_be_bytes());
    for (k, v) in pairs {
        put(&mut out, k.as_bytes())?;
        put(&mut out, v.as_bytes())?;
    }
    put(&mut out, request.body)?;
    Ok(*blake3::keyed_hash(salt, &out).as_bytes())
}

/// `response_hash`: BLAKE3 keyed with `salt` over the domain tag and the
/// length-prefixed raw body bytes.
pub fn response_hash(salt: &[u8; SALT_LEN], body: &[u8]) -> Result<[u8; 32], Error> {
    check_salt(salt)?;
    let mut out = RESPONSE_DOMAIN.to_vec();
    put(&mut out, body)?;
    Ok(*blake3::keyed_hash(salt, &out).as_bytes())
}

/// `session_nonce` of a delivery receipt: the first 16 bytes of BLAKE3 over the
/// domain tag and the length-prefixed x402 payment payload, exactly the bytes the
/// client sent (the base64-decoded `PAYMENT-SIGNATURE` header). Binds one receipt
/// to one payment authorization without canonicalizing JSON.
pub fn payment_nonce(payment_payload: &[u8]) -> [u8; 16] {
    let mut out = PAYMENT_DOMAIN.to_vec();
    put(&mut out, payment_payload).expect("payment payload longer than 4 GiB");
    let full = *arkhe_core::hash_blake3(&out).as_bytes();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&full[..16]);
    nonce
}

/// Values the host requires; `None` leaves a field unconstrained.
#[derive(Debug, Clone, Copy, Default)]
pub struct Expectation<'a> {
    pub policy_id: Option<[u8; 16]>,
    pub source_fp: Option<[u8; 32]>,
    pub session_nonce: Option<[u8; 16]>,
    /// Blinding salt from the evidence store; required by `request` and `response`.
    pub salt: Option<[u8; SALT_LEN]>,
    /// Request the host believes was sent; re-hashed against `request_hash`.
    pub request: Option<Request<'a>>,
    /// Stored response body; re-hashed against `response_hash`.
    pub response: Option<&'a [u8]>,
}

/// Signs a retrieval receipt using an ML-DSA-65 keypair under `CONTEXT`.
pub fn sign(receipt: &Receipt, keypair: &MlDsa65KeyPair) -> Vec<u8> {
    sign_under(CONTEXT, receipt, keypair)
}

/// Signs a delivery receipt using an ML-DSA-65 keypair under `DELIVERY_CONTEXT`.
pub fn sign_delivery(receipt: &Receipt, keypair: &MlDsa65KeyPair) -> Vec<u8> {
    sign_under(DELIVERY_CONTEXT, receipt, keypair)
}

fn sign_under(context: &[u8], receipt: &Receipt, keypair: &MlDsa65KeyPair) -> Vec<u8> {
    let payload = receipt.payload();
    let mut msg_with_context = Vec::with_capacity(context.len() + payload.len());
    msg_with_context.extend_from_slice(context);
    msg_with_context.extend_from_slice(&payload);
    let sig = keypair.sign(&msg_with_context);

    // Format signed wire buffer: payload + signature
    let mut out = Vec::with_capacity(payload.len() + sig.sig_bytes.len());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&sig.sig_bytes);
    out
}

/// Authenticates a client-signed retrieval receipt against a host-pinned
/// ML-DSA-65 public key. Fail-closed.
pub fn verify(
    signed: &[u8],
    public_key: &MlDsa65PublicKey,
    expect: &Expectation<'_>,
) -> Result<Receipt, Error> {
    verify_under(CONTEXT, signed, public_key, expect)
}

/// Authenticates a service-signed delivery receipt. Pass the payment payload's
/// [`payment_nonce`] as `expect.session_nonce` to bind it to one payment.
pub fn verify_delivery(
    signed: &[u8],
    public_key: &MlDsa65PublicKey,
    expect: &Expectation<'_>,
) -> Result<Receipt, Error> {
    verify_under(DELIVERY_CONTEXT, signed, public_key, expect)
}

fn verify_under(
    context: &[u8],
    signed: &[u8],
    public_key: &MlDsa65PublicKey,
    expect: &Expectation<'_>,
) -> Result<Receipt, Error> {
    if signed.len() != SIGNED_LEN {
        return Err(Error::Length);
    }
    if public_key.key_bytes.len() != PUBLIC_KEY_LEN {
        return Err(Error::PublicKey);
    }
    let payload: &[u8; PAYLOAD_LEN] = signed[..PAYLOAD_LEN]
        .try_into()
        .map_err(|_| Error::Length)?;
    let receipt = Receipt::decode_payload(payload)?;

    if public_key.key_bytes.len() != PUBLIC_KEY_LEN {
        return Err(Error::PublicKey);
    }

    let sig_bytes = &signed[PAYLOAD_LEN..];
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err(Error::Signature);
    }
    let signature = MlDsa65Signature {
        sig_bytes: sig_bytes.to_vec(),
    };

    let mut msg_with_context = Vec::with_capacity(context.len() + payload.len());
    msg_with_context.extend_from_slice(context);
    msg_with_context.extend_from_slice(payload);

    if !public_key.verify(&msg_with_context, &signature) {
        return Err(Error::Signature);
    }

    if expect.policy_id.is_some_and(|v| v != receipt.policy_id) {
        return Err(Error::Mismatch("POLICY_ID"));
    }
    if expect.source_fp.is_some_and(|v| v != receipt.source_fp) {
        return Err(Error::Mismatch("SOURCE_FP"));
    }
    if expect
        .session_nonce
        .is_some_and(|v| v != receipt.session_nonce)
    {
        return Err(Error::Mismatch("SESSION_NONCE"));
    }
    if expect.request.is_none() && expect.response.is_none() {
        return Ok(receipt);
    }
    let salt = expect.salt.ok_or(Error::Salt)?;
    if let Some(request) = &expect.request {
        if request_hash(&salt, request)? != receipt.request_hash {
            return Err(Error::Mismatch("REQUEST"));
        }
    }
    if let Some(body) = expect.response {
        if response_hash(&salt, body)? != receipt.response_hash {
            return Err(Error::Mismatch("RESPONSE_CONTENT"));
        }
    }
    Ok(receipt)
}
