use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v2";
pub const VALIDATOR_SET_DOMAIN: &str = "ARKHE:OPENCLAW:VALIDATOR_SET:v1";
pub const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v2";
pub const QUORUM_CERTIFICATE_DOMAIN: &str = "ARKHE:OPENCLAW:QUORUM_CERTIFICATE:v1";
pub const AFIR_RECEIPT_DOMAIN: &[u8] = b"ARKHE:AFIR:INFERENCE_CLAIM:v1";

pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
    #[error("Lote de vouchers de liquidação não pode estar vazio")]
    EmptySettlementBatch,
    #[error("Chave pública ML-DSA-65 inválida ou incompatível com o hash fixado")]
    InvalidSenderPubkey,
    #[error("Assinatura ML-DSA-65 inválida no voucher de nonce {nonce}")]
    InvalidMlDsa65Signature { nonce: u64 },
    #[error("Inconsistência de domínio ou canal no lote de liquidação")]
    SettlementDomainMismatch,
    #[error("Nonce não estritamente monotônico: anterior {previous}, atual {current}")]
    NonMonotonicNonce { previous: u64, current: u64 },
    #[error("Valor acumulado decrescente ou excede o depósito máximo do canal")]
    InvalidCumulativeAmount,
    #[error("Resumo criptográfico do voucher de liquidação inválido")]
    InvalidSettlementDigest,
    #[error("Conjunto de validadores BFT inválido: {0}")]
    InvalidValidatorSet(String),
    #[error("Época ou identificador de cadeia divergente no certificado BFT")]
    BftDomainMismatch,
    #[error("Resumo do conjunto de validadores divergente")]
    ValidatorSetHashMismatch,
    #[error("Quórum BFT insuficiente (> 2/3 obrigatório): assinado {signed}, total {total}")]
    InsufficientBftQuorum { signed: u64, total: u64 },
    #[error("Voto duplicado ou inválido no certificado de quórum para validador {voter_id}")]
    InvalidBftVote { voter_id: String },
    #[error("Assinatura Ed25519 inválida para validador {voter_id}")]
    InvalidEd25519Signature { voter_id: String },
    #[error("Resumo do certificado de quórum divergente")]
    CertificateHashMismatch,
    #[error("Reivindicação de inferência inválida: {0}")]
    InvalidInferenceClaim(String),
    #[error("Erro de serialização CBOR canônica: {0}")]
    Serialization(String),
}

// ============================================================================
// Shared Cryptographic & Canonical Encoding Helpers (matching arkhe-p2p-core)
// ============================================================================

pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn hash_domain(domain: &str, data: &[u8]) -> [u8; 32] {
    let mut key_hasher = blake3::Hasher::new();
    key_hasher.update(b"ARKHE:DOMAIN_KEY:v1:");
    key_hasher.update(domain.as_bytes());
    let derived_key = *key_hasher.finalize().as_bytes();

    let mut hasher = blake3::Hasher::new_keyed(&derived_key);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Canonical deterministic CBOR encoding matching `arkhe_core::to_canonical_cbor`.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, GuestError> {
    let cbor_val =
        ciborium::Value::serialized(value).map_err(|e| GuestError::Serialization(e.to_string()))?;
    let mut out = Vec::new();
    encode_canonical_value(&cbor_val, &mut out)?;
    Ok(out)
}

fn encode_canonical_value(val: &ciborium::Value, out: &mut Vec<u8>) -> Result<(), GuestError> {
    match val {
        ciborium::Value::Integer(int) => {
            let n = i128::from(*int);
            if n >= 0 {
                let u = u64::try_from(n)
                    .map_err(|_| GuestError::Serialization("unsigned integer overflow".into()))?;
                encode_major_u64(0, u, out);
            } else {
                let i = i64::try_from(n)
                    .map_err(|_| GuestError::Serialization("negative integer underflow".into()))?;
                let enc = (-1i128 - i128::from(i)) as u64;
                encode_major_u64(1, enc, out);
            }
        }
        ciborium::Value::Bytes(bytes) => {
            encode_major_u64(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        ciborium::Value::Text(text) => {
            encode_major_u64(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        ciborium::Value::Array(items) => {
            encode_major_u64(4, items.len() as u64, out);
            for item in items {
                encode_canonical_value(item, out)?;
            }
        }
        ciborium::Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                let mut vb = Vec::new();
                encode_canonical_value(k, &mut kb)?;
                encode_canonical_value(v, &mut vb)?;
                encoded_entries.push((kb, vb));
            }
            // RFC 8949 deterministic map key ordering: shortest encoded key first, then lexicographic.
            encoded_entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
            for pair in encoded_entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(GuestError::Serialization("duplicate CBOR map key".into()));
                }
            }
            encode_major_u64(5, encoded_entries.len() as u64, out);
            for (kb, vb) in encoded_entries {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        ciborium::Value::Bool(false) => out.push(0xf4),
        ciborium::Value::Bool(true) => out.push(0xf5),
        ciborium::Value::Null => out.push(0xf6),
        _ => {
            return Err(GuestError::Serialization(
                "unsupported CBOR value in canonical encoder".into(),
            ));
        }
    }
    Ok(())
}

fn encode_major_u64(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&v.to_be_bytes());
    word
}

fn abi_word_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr);
    word
}

fn abi_word_bool(b: bool) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[31] = u8::from(b);
    word
}

// ============================================================================
// Program 1: ML-DSA-65 StreamingSettlement Batch Verification
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementVoucher {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementBatchInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey: Vec<u8>,
    pub expected_sender_pubkey_hash: [u8; 32],
    pub max_deposit: u64,
    pub vouchers: Vec<SettlementVoucher>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementPublicValues {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey_hash: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
}

impl SettlementPublicValues {
    /// Solidity ABI encoding matching `PaymentChannel.SettlementPublicValues` (6 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 * 32);
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.verifying_contract));
        out.extend_from_slice(&self.channel_id);
        out.extend_from_slice(&self.sender_pubkey_hash);
        out.extend_from_slice(&abi_word_u64(self.cumulative_amount));
        out.extend_from_slice(&abi_word_u64(self.nonce));
        out
    }
}

/// Reconstructs the exact canonical payload signed by `StreamingSettlement` in `payment.rs`.
pub fn settlement_canonical_payload(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    channel_id: &[u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 8 + 20 + 32 + 8 + 8);
    payload.extend_from_slice(SETTLEMENT_DOMAIN);
    payload.extend_from_slice(&chain_id.to_be_bytes());
    payload.extend_from_slice(verifying_contract);
    payload.extend_from_slice(channel_id);
    payload.extend_from_slice(&cumulative_amount.to_be_bytes());
    payload.extend_from_slice(&nonce.to_be_bytes());
    payload
}

/// Verifies a batch of one or more ML-DSA-65 `StreamingSettlement` vouchers against the sender's
/// pinned BLAKE3 `sender_pubkey_hash` and outputs the final settlement public state.
pub fn verify_mldsa65_settlement_batch(
    input: &SettlementBatchInput,
) -> Result<SettlementPublicValues, GuestError> {
    if input.vouchers.is_empty() {
        return Err(GuestError::EmptySettlementBatch);
    }
    if input.sender_pubkey.len() != MLDSA65_PK_LEN {
        return Err(GuestError::InvalidSenderPubkey);
    }

    let computed_pk_hash = hash_blake3(&input.sender_pubkey);
    if computed_pk_hash != input.expected_sender_pubkey_hash {
        return Err(GuestError::InvalidSenderPubkey);
    }

    let pk_bytes: [u8; MLDSA65_PK_LEN] = input
        .sender_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| GuestError::InvalidSenderPubkey)?;
    let ml_dsa_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
        .map_err(|_| GuestError::InvalidSenderPubkey)?;

    let mut prev_nonce = 0u64;
    let mut prev_amount = 0u64;

    for voucher in &input.vouchers {
        if voucher.chain_id != input.chain_id
            || voucher.verifying_contract != input.verifying_contract
            || voucher.channel_id != input.channel_id
        {
            return Err(GuestError::SettlementDomainMismatch);
        }
        if voucher.nonce <= prev_nonce {
            return Err(GuestError::NonMonotonicNonce {
                previous: prev_nonce,
                current: voucher.nonce,
            });
        }
        if voucher.cumulative_amount < prev_amount || voucher.cumulative_amount > input.max_deposit
        {
            return Err(GuestError::InvalidCumulativeAmount);
        }

        let canonical = settlement_canonical_payload(
            voucher.chain_id,
            &voucher.verifying_contract,
            &voucher.channel_id,
            voucher.cumulative_amount,
            voucher.nonce,
        );
        let expected_digest = hash_blake3(&canonical);
        if voucher.settlement_digest != expected_digest {
            return Err(GuestError::InvalidSettlementDigest);
        }

        if voucher.signature.len() != MLDSA65_SIG_LEN {
            return Err(GuestError::InvalidMlDsa65Signature {
                nonce: voucher.nonce,
            });
        }
        let sig_bytes: [u8; MLDSA65_SIG_LEN] =
            voucher.signature.as_slice().try_into().map_err(|_| {
                GuestError::InvalidMlDsa65Signature {
                    nonce: voucher.nonce,
                }
            })?;

        if !ml_dsa_pk.verify(&canonical, &sig_bytes, &[]) {
            return Err(GuestError::InvalidMlDsa65Signature {
                nonce: voucher.nonce,
            });
        }

        prev_nonce = voucher.nonce;
        prev_amount = voucher.cumulative_amount;
    }

    Ok(SettlementPublicValues {
        chain_id: input.chain_id,
        verifying_contract: input.verifying_contract,
        channel_id: input.channel_id,
        sender_pubkey_hash: computed_pk_hash,
        cumulative_amount: prev_amount,
        nonce: prev_nonce,
    })
}

// ============================================================================
// Program 2: OpenCLAW Ed25519 BFT QuorumCertificate Verification
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestValidatorSet {
    pub chain_id: String,
    pub epoch: u64,
    pub byzantine_nodes: usize,
    pub validators: BTreeMap<String, [u8; 32]>,
    pub validator_set_hash: [u8; 32],
}

#[derive(Serialize)]
struct ValidatorSetHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &'a BTreeMap<String, [u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBftVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub voter_id: String,
    pub proposal_id: [u8; 32],
    pub approve: bool,
    pub round: u64,
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct VoteSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    voter_id: &'a str,
    proposal_id: &'a [u8; 32],
    approve: bool,
    round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestQuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub votes: Vec<GuestBftVote>,
    pub certificate_hash: [u8; 32],
}

#[derive(Serialize)]
struct QuorumCertificateHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    proposal_id: &'a [u8; 32],
    round: u64,
    approve: bool,
    votes: &'a [GuestBftVote],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftQuorumInput {
    pub evm_chain_id: u64,
    pub governance_contract: [u8; 20],
    pub expected_validator_set_hash: [u8; 32],
    pub expected_epoch: u64,
    pub validator_set: GuestValidatorSet,
    pub certificate: GuestQuorumCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftQuorumPublicValues {
    pub chain_id: u64,
    pub governance_contract: [u8; 20],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub signed_weight: u64,
    pub total_weight: u64,
    pub certificate_hash: [u8; 32],
}

impl BftQuorumPublicValues {
    /// Solidity ABI encoding matching `Governance.BftQuorumPublicValues` (10 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 * 32);
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.governance_contract));
        out.extend_from_slice(&self.validator_set_hash);
        out.extend_from_slice(&abi_word_u64(self.epoch));
        out.extend_from_slice(&self.proposal_id);
        out.extend_from_slice(&abi_word_u64(self.round));
        out.extend_from_slice(&abi_word_bool(self.approve));
        out.extend_from_slice(&abi_word_u64(self.signed_weight));
        out.extend_from_slice(&abi_word_u64(self.total_weight));
        out.extend_from_slice(&self.certificate_hash);
        out
    }
}

pub fn compute_validator_set_hash(
    chain_id: &str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &BTreeMap<String, [u8; 32]>,
) -> Result<[u8; 32], GuestError> {
    let payload = ValidatorSetHashPayload {
        chain_id,
        epoch,
        byzantine_nodes,
        validators,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(VALIDATOR_SET_DOMAIN, &encoded))
}

pub fn compute_vote_signing_digest(vote: &GuestBftVote) -> Result<[u8; 32], GuestError> {
    let payload = VoteSigningPayload {
        chain_id: &vote.chain_id,
        epoch: vote.epoch,
        validator_set_hash: &vote.validator_set_hash,
        voter_id: &vote.voter_id,
        proposal_id: &vote.proposal_id,
        approve: vote.approve,
        round: vote.round,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(BFT_VOTE_DOMAIN, &encoded))
}

pub fn compute_quorum_certificate_hash(
    cert: &GuestQuorumCertificate,
) -> Result<[u8; 32], GuestError> {
    let payload = QuorumCertificateHashPayload {
        chain_id: &cert.chain_id,
        epoch: cert.epoch,
        validator_set_hash: &cert.validator_set_hash,
        proposal_id: &cert.proposal_id,
        round: cert.round,
        approve: cert.approve,
        votes: &cert.votes,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(QUORUM_CERTIFICATE_DOMAIN, &encoded))
}

/// Verifies an OpenCLAW Ed25519 BFT `QuorumCertificate` against the committed `ValidatorSet`
/// and enforces strict `> 2/3` quorum weight.
pub fn verify_openclaw_bft_quorum(
    input: &BftQuorumInput,
) -> Result<BftQuorumPublicValues, GuestError> {
    let vs = &input.validator_set;
    let cert = &input.certificate;

    let total_nodes = vs.validators.len();
    if total_nodes == 0 {
        return Err(GuestError::InvalidValidatorSet(
            "conjunto de validadores vazio".into(),
        ));
    }
    if vs
        .byzantine_nodes
        .checked_mul(3)
        .is_none_or(|b3| b3 >= total_nodes)
    {
        return Err(GuestError::InvalidValidatorSet(
            "limite bizantino excedido (3f >= n)".into(),
        ));
    }

    // Validate unique valid Ed25519 verifying keys in ValidatorSet.
    let mut seen_keys: HashMap<[u8; 32], &str> = HashMap::with_capacity(total_nodes);
    for (voter_id, key_bytes) in &vs.validators {
        VerifyingKey::from_bytes(key_bytes).map_err(|_| {
            GuestError::InvalidValidatorSet(format!("chave Ed25519 inválida para {voter_id}"))
        })?;
        if seen_keys.insert(*key_bytes, voter_id.as_str()).is_some() {
            return Err(GuestError::InvalidValidatorSet(format!(
                "chave Ed25519 duplicada para {voter_id}"
            )));
        }
    }

    let computed_vs_hash =
        compute_validator_set_hash(&vs.chain_id, vs.epoch, vs.byzantine_nodes, &vs.validators)?;
    if computed_vs_hash != vs.validator_set_hash
        || computed_vs_hash != input.expected_validator_set_hash
    {
        return Err(GuestError::ValidatorSetHashMismatch);
    }

    if vs.epoch != input.expected_epoch
        || cert.epoch != vs.epoch
        || cert.chain_id != vs.chain_id
        || cert.validator_set_hash != computed_vs_hash
    {
        return Err(GuestError::BftDomainMismatch);
    }

    let total_weight = total_nodes as u64;
    let signed_weight = cert.votes.len() as u64;
    // Enforce strict > 2/3 BFT quorum weight.
    if signed_weight
        .checked_mul(3)
        .is_none_or(|s3| s3 <= total_weight.saturating_mul(2))
    {
        return Err(GuestError::InsufficientBftQuorum {
            signed: signed_weight,
            total: total_weight,
        });
    }

    let mut seen_voters: HashSet<&str> = HashSet::with_capacity(cert.votes.len());
    for vote in &cert.votes {
        if vote.chain_id != vs.chain_id
            || vote.epoch != vs.epoch
            || vote.validator_set_hash != computed_vs_hash
            || vote.proposal_id != cert.proposal_id
            || vote.round != cert.round
            || vote.approve != cert.approve
        {
            return Err(GuestError::InvalidBftVote {
                voter_id: vote.voter_id.clone(),
            });
        }
        if !seen_voters.insert(vote.voter_id.as_str()) {
            return Err(GuestError::InvalidBftVote {
                voter_id: vote.voter_id.clone(),
            });
        }
        let key_bytes =
            vs.validators
                .get(&vote.voter_id)
                .ok_or_else(|| GuestError::InvalidBftVote {
                    voter_id: vote.voter_id.clone(),
                })?;
        let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| GuestError::InvalidBftVote {
            voter_id: vote.voter_id.clone(),
        })?;

        if vote.signature.len() != 64 {
            return Err(GuestError::InvalidEd25519Signature {
                voter_id: vote.voter_id.clone(),
            });
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&vote.signature);
        let sig = Ed25519Signature::from_bytes(&sig_bytes);

        let digest = compute_vote_signing_digest(vote)?;
        vk.verify_strict(&digest, &sig)
            .map_err(|_| GuestError::InvalidEd25519Signature {
                voter_id: vote.voter_id.clone(),
            })?;
    }

    let computed_cert_hash = compute_quorum_certificate_hash(cert)?;
    if computed_cert_hash != cert.certificate_hash {
        return Err(GuestError::CertificateHashMismatch);
    }

    Ok(BftQuorumPublicValues {
        chain_id: input.evm_chain_id,
        governance_contract: input.governance_contract,
        validator_set_hash: computed_vs_hash,
        epoch: vs.epoch,
        proposal_id: cert.proposal_id,
        round: cert.round,
        approve: cert.approve,
        signed_weight,
        total_weight,
        certificate_hash: computed_cert_hash,
    })
}

// ============================================================================
// Program 3: Inference Attestation Claim Verification (AFiR / TDX / ZKML)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum GuestProvenanceRoute {
    AfirDefault = 0,
    TeeAccelerated = 1,
    ZkmlCertified = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceClaimInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey: Vec<u8>,
    pub signature_or_evidence: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferencePublicValues {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey_hash: [u8; 32],
}

impl InferencePublicValues {
    /// Solidity ABI encoding matching `InferenceAttestation.InferencePublicValues` (8 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 * 32);
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.verifying_contract));
        out.extend_from_slice(&self.inference_root);
        out.extend_from_slice(&self.model_weights_cid_hash);
        out.extend_from_slice(&abi_word_u64(self.provenance_route as u64));
        out.extend_from_slice(&self.proof_digest);
        out.extend_from_slice(&self.measurement_digest);
        out.extend_from_slice(&self.prover_pubkey_hash);
        out
    }
}

pub fn afir_claim_payload(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    inference_root: &[u8; 32],
    model_weights_cid_hash: &[u8; 32],
    proof_digest: &[u8; 32],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(AFIR_RECEIPT_DOMAIN.len() + 8 + 20 + 96);
    payload.extend_from_slice(AFIR_RECEIPT_DOMAIN);
    payload.extend_from_slice(&chain_id.to_be_bytes());
    payload.extend_from_slice(verifying_contract);
    payload.extend_from_slice(inference_root);
    payload.extend_from_slice(model_weights_cid_hash);
    payload.extend_from_slice(proof_digest);
    payload
}

pub fn verify_inference_claim(
    input: &InferenceClaimInput,
) -> Result<InferencePublicValues, GuestError> {
    if input.inference_root == [0u8; 32] || input.proof_digest == [0u8; 32] {
        return Err(GuestError::InvalidInferenceClaim(
            "raiz de inferência ou resumo de prova vazio".into(),
        ));
    }
    if input.prover_pubkey.is_empty() {
        return Err(GuestError::InvalidInferenceClaim(
            "chave pública do provador ausente".into(),
        ));
    }

    match input.provenance_route {
        GuestProvenanceRoute::AfirDefault => {
            if input.prover_pubkey.len() != MLDSA65_PK_LEN
                || input.signature_or_evidence.len() != MLDSA65_SIG_LEN
            {
                return Err(GuestError::InvalidInferenceClaim(
                    "tamanho inválido de chave ou assinatura ML-DSA-65 para AFiR".into(),
                ));
            }
            let pk_bytes: [u8; MLDSA65_PK_LEN] =
                input.prover_pubkey.as_slice().try_into().map_err(|_| {
                    GuestError::InvalidInferenceClaim("chave ML-DSA-65 inválida".into())
                })?;
            let sig_bytes: [u8; MLDSA65_SIG_LEN] = input
                .signature_or_evidence
                .as_slice()
                .try_into()
                .map_err(|_| {
                    GuestError::InvalidInferenceClaim("assinatura ML-DSA-65 inválida".into())
                })?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| {
                GuestError::InvalidInferenceClaim("chave pública ML-DSA-65 malformada".into())
            })?;
            let payload = afir_claim_payload(
                input.chain_id,
                &input.verifying_contract,
                &input.inference_root,
                &input.model_weights_cid_hash,
                &input.proof_digest,
            );
            if !pk.verify(&payload, &sig_bytes, &[]) {
                return Err(GuestError::InvalidInferenceClaim(
                    "assinatura ML-DSA-65 do recibo AFiR falhou".into(),
                ));
            }
        }
        GuestProvenanceRoute::TeeAccelerated => {
            if input.measurement_digest == [0u8; 32] {
                return Err(GuestError::InvalidInferenceClaim(
                    "medição MRTD Intel TDX ausente".into(),
                ));
            }
            if hash_blake3(&input.signature_or_evidence) != input.proof_digest {
                return Err(GuestError::InvalidInferenceClaim(
                    "resumo BLAKE3 da cotação Intel TDX divergente".into(),
                ));
            }
        }
        GuestProvenanceRoute::ZkmlCertified => {
            if hash_blake3(&input.signature_or_evidence) != input.proof_digest {
                return Err(GuestError::InvalidInferenceClaim(
                    "resumo BLAKE3 da prova ZKML divergente".into(),
                ));
            }
        }
    }

    Ok(InferencePublicValues {
        chain_id: input.chain_id,
        verifying_contract: input.verifying_contract,
        inference_root: input.inference_root,
        model_weights_cid_hash: input.model_weights_cid_hash,
        provenance_route: input.provenance_route,
        proof_digest: input.proof_digest,
        measurement_digest: input.measurement_digest,
        prover_pubkey_hash: hash_blake3(&input.prover_pubkey),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GuestRequest {
    SettlementBatch(SettlementBatchInput),
    BftQuorum(BftQuorumInput),
    InferenceClaim(InferenceClaimInput),
}

pub fn execute_guest_request(request: &GuestRequest) -> Result<Vec<u8>, GuestError> {
    match request {
        GuestRequest::SettlementBatch(input) => {
            Ok(verify_mldsa65_settlement_batch(input)?.abi_encode())
        }
        GuestRequest::BftQuorum(input) => Ok(verify_openclaw_bft_quorum(input)?.abi_encode()),
        GuestRequest::InferenceClaim(input) => Ok(verify_inference_claim(input)?.abi_encode()),
    }
}
