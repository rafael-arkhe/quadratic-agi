use crate::receipt::{AfirReceipt, ReceiptError, AFIR_RECEIPT_VERSION};
use arkhe_crypto::MlDsa65PublicKey;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Configurable replay-protection policy for stateful AFiR verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReplayPolicy {
    /// Maximum allowed age of a receipt timestamp relative to `now_unix_secs`.
    pub max_receipt_age_secs: u64,
    /// Maximum allowed future clock skew relative to `now_unix_secs`.
    pub max_clock_skew_secs: u64,
    /// Maximum number of nonces retained in memory (FIFO eviction when exceeded).
    pub max_tracked_nonces: usize,
}

impl Default for AfirReplayPolicy {
    fn default() -> Self {
        Self {
            max_receipt_age_secs: 300,
            max_clock_skew_secs: 30,
            max_tracked_nonces: 100_000,
        }
    }
}

/// Serializable replay-protection snapshot for synchronizing state across `hyperspace-node` peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReplaySnapshot {
    pub seen_nonces: Vec<[u8; 16]>,
    pub last_sequence_by_session: HashMap<String, u64>,
}

/// Stateful replay guard tracking seen nonces and per-session monotonic `sequence_number`.
#[derive(Clone, Debug)]
pub struct AfirReplayGuard {
    policy: AfirReplayPolicy,
    seen_nonces: HashSet<[u8; 16]>,
    nonce_order: VecDeque<[u8; 16]>,
    last_sequence_by_session: HashMap<String, u64>,
}

impl AfirReplayGuard {
    pub fn new(policy: AfirReplayPolicy) -> Self {
        Self {
            policy,
            seen_nonces: HashSet::new(),
            nonce_order: VecDeque::new(),
            last_sequence_by_session: HashMap::new(),
        }
    }

    pub fn policy(&self) -> &AfirReplayPolicy {
        &self.policy
    }

    /// Validates timestamp window, nonce uniqueness, and monotonic `sequence_number`
    /// without mutating state.
    pub fn check_receipt(
        &self,
        receipt: &AfirReceipt,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        // 1. Timestamp window check
        let min_ts = now_unix_secs.saturating_sub(self.policy.max_receipt_age_secs);
        let max_ts = now_unix_secs.saturating_add(self.policy.max_clock_skew_secs);
        if receipt.timestamp < min_ts || receipt.timestamp > max_ts {
            return Err(VerificationError::TimestampOutOfWindow {
                timestamp: receipt.timestamp,
                now: now_unix_secs,
                max_age_secs: self.policy.max_receipt_age_secs,
                max_skew_secs: self.policy.max_clock_skew_secs,
            });
        }

        // 2. Nonce uniqueness check
        if self.seen_nonces.contains(&receipt.nonce) {
            return Err(VerificationError::ReplayedNonce);
        }

        // 3. Per-session monotonic sequence_number check
        if let Some(&last_seq) = self.last_sequence_by_session.get(&receipt.session_id) {
            if receipt.sequence_number <= last_seq {
                return Err(VerificationError::SequenceRegression {
                    session_id: receipt.session_id.clone(),
                    last_accepted: last_seq,
                    received: receipt.sequence_number,
                });
            }
        }

        Ok(())
    }

    /// Commits a verified receipt into the replay guard state.
    pub fn record_accepted(&mut self, receipt: &AfirReceipt) {
        if self.seen_nonces.insert(receipt.nonce) {
            self.nonce_order.push_back(receipt.nonce);
            while self.nonce_order.len() > self.policy.max_tracked_nonces {
                if let Some(oldest) = self.nonce_order.pop_front() {
                    self.seen_nonces.remove(&oldest);
                }
            }
        }
        let entry = self
            .last_sequence_by_session
            .entry(receipt.session_id.clone())
            .or_insert(0);
        if receipt.sequence_number > *entry {
            *entry = receipt.sequence_number;
        }
    }

    /// Exports a serializable snapshot for DAG / peer synchronization.
    pub fn snapshot(&self) -> AfirReplaySnapshot {
        AfirReplaySnapshot {
            seen_nonces: self.nonce_order.iter().copied().collect(),
            last_sequence_by_session: self.last_sequence_by_session.clone(),
        }
    }

    /// Merges a peer snapshot into this guard (monotonically advancing session sequences
    /// and unioning seen nonces).
    pub fn merge_snapshot(&mut self, snapshot: &AfirReplaySnapshot) {
        for &nonce in &snapshot.seen_nonces {
            if self.seen_nonces.insert(nonce) {
                self.nonce_order.push_back(nonce);
                while self.nonce_order.len() > self.policy.max_tracked_nonces {
                    if let Some(oldest) = self.nonce_order.pop_front() {
                        self.seen_nonces.remove(&oldest);
                    }
                }
            }
        }
        for (session, &seq) in &snapshot.last_sequence_by_session {
            let entry = self
                .last_sequence_by_session
                .entry(session.clone())
                .or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
    }

    pub fn last_sequence(&self, session_id: &str) -> Option<u64> {
        self.last_sequence_by_session.get(session_id).copied()
    }

    pub fn has_seen_nonce(&self, nonce: &[u8; 16]) -> bool {
        self.seen_nonces.contains(nonce)
    }
}

impl Default for AfirReplayGuard {
    fn default() -> Self {
        Self::new(AfirReplayPolicy::default())
    }
}

pub struct AfirVerifier;

impl AfirVerifier {
    pub fn verify_offline(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), VerificationError> {
        if receipt.version != AFIR_RECEIPT_VERSION {
            return Err(VerificationError::UnsupportedVersion(receipt.version));
        }

        if receipt.nonce == [0u8; 16] {
            return Err(VerificationError::ZeroNonce);
        }

        let Some(pinned_key) = trusted_keys
            .iter()
            .find(|k| *k == &receipt.signer_public_key)
        else {
            return Err(VerificationError::UntrustedSigner);
        };

        let payload = AfirReceipt::compute_signing_payload(
            &receipt.session_id,
            receipt.sequence_number,
            receipt.timestamp,
            &receipt.nonce,
            &receipt.model_weights_cid,
            &receipt.input_digest,
            &receipt.output_digest,
            &receipt.inference_root,
            pinned_key,
        )?;

        if !pinned_key.verify(&payload, &receipt.signature) {
            return Err(VerificationError::InvalidSignature);
        }

        Ok(())
    }

    pub fn verify_with_trusted_keys(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), VerificationError> {
        Self::verify_offline(receipt, trusted_keys)
    }

    /// Full stateful verification combining cryptographic signature validation with
    /// timestamp window, nonce uniqueness, and monotonic `sequence_number` enforcement.
    pub fn verify_with_replay_protection(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
        replay_guard: &mut AfirReplayGuard,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        Self::verify_offline(receipt, trusted_keys)?;
        replay_guard.check_receipt(receipt, now_unix_secs)?;
        replay_guard.record_accepted(receipt);
        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
pub enum VerificationError {
    #[error("Versão AFiR não suportada: {0}")]
    UnsupportedVersion(u8),
    #[error("O nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,
    #[error("Assinatura ML-DSA-65 inválida no recibo AFiR")]
    InvalidSignature,
    #[error("A chave signatária do recibo AFiR não está nas chaves confiáveis")]
    UntrustedSigner,
    #[error("Enquadramento de payload inválido no recibo AFiR: {0}")]
    InvalidPayload(#[from] ReceiptError),
    #[error("Replay detectado: nonce do recibo AFiR já foi utilizado")]
    ReplayedNonce,
    #[error(
        "Regressão de sequence_number na sessão `{session_id}`: último aceito={last_accepted}, recebido={received}"
    )]
    SequenceRegression {
        session_id: String,
        last_accepted: u64,
        received: u64,
    },
    #[error(
        "Timestamp do recibo AFiR fora da janela permitida (ts={timestamp}, now={now}, max_age={max_age_secs}s, max_skew={max_skew_secs}s)"
    )]
    TimestampOutOfWindow {
        timestamp: u64,
        now: u64,
        max_age_secs: u64,
        max_skew_secs: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::AfirSigner;
    use arkhe_core::hash_blake3;
    use arkhe_crypto::{MlDsa65KeyPair, MlDsa65Signature, MLDSA65_SIGNATURE_LEN};

    const TEST_TIMESTAMP: u64 = 1_770_000_000;
    const TEST_NONCE: [u8; 16] = [0x42; 16];

    #[test]
    fn test_afir_issue_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let input_digest = hash_blake3(b"user_prompt_tokens");
        let output_digest = hash_blake3(b"generated_token_ids");
        let inference_root = hash_blake3(b"spice_merkle_root");

        let receipt = signer
            .issue_receipt(
                "session-abc",
                1,
                TEST_TIMESTAMP,
                TEST_NONCE,
                "bafk2-blake3-llama3-weights",
                input_digest,
                output_digest,
                inference_root,
            )
            .expect("valid receipt should be issued");

        assert_eq!(receipt.version, AFIR_RECEIPT_VERSION);
        assert!(AfirVerifier::verify_offline(&receipt, &trusted_keys).is_ok());

        let mut tampered = receipt.clone();
        tampered.output_digest = hash_blake3(b"tampered");
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        let mut tampered_ts = receipt.clone();
        tampered_ts.timestamp += 1;
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered_ts, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        let mut tampered_nonce = receipt.clone();
        tampered_nonce.nonce[0] ^= 0x01;
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered_nonce, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        // Legacy v1 receipt rejected cleanly
        let mut legacy = receipt.clone();
        legacy.version = 1;
        assert!(matches!(
            AfirVerifier::verify_offline(&legacy, &trusted_keys),
            Err(VerificationError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn test_afir_rejects_untrusted_key_and_empty_trusted_list() {
        let trusted_keypair = MlDsa65KeyPair::generate();
        let attacker_keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![trusted_keypair.public.clone()];

        let attacker_signer = AfirSigner::new(attacker_keypair);
        let input_digest = hash_blake3(b"prompt");
        let output_digest = hash_blake3(b"reply");
        let inference_root = hash_blake3(b"root");

        let self_signed_attacker = attacker_signer
            .issue_receipt(
                "sess-attacker",
                1,
                TEST_TIMESTAMP,
                TEST_NONCE,
                "cid-1",
                input_digest,
                output_digest,
                inference_root,
            )
            .unwrap();

        assert!(matches!(
            AfirVerifier::verify_offline(&self_signed_attacker, &trusted_keys),
            Err(VerificationError::UntrustedSigner)
        ));

        assert!(matches!(
            AfirVerifier::verify_offline(&self_signed_attacker, &[]),
            Err(VerificationError::UntrustedSigner)
        ));
    }

    #[test]
    fn test_afir_rejects_zero_nonce_on_issue_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        assert_eq!(
            signer.issue_receipt("sess", 1, TEST_TIMESTAMP, [0u8; 16], "cid", d1, d2, d3),
            Err(ReceiptError::ZeroNonce)
        );

        let mut receipt = signer
            .issue_receipt("sess", 1, TEST_TIMESTAMP, TEST_NONCE, "cid", d1, d2, d3)
            .unwrap();
        receipt.nonce = [0u8; 16];
        assert!(matches!(
            AfirVerifier::verify_offline(&receipt, &trusted_keys),
            Err(VerificationError::ZeroNonce)
        ));
    }

    #[test]
    fn test_afir_payload_framing_prevents_boundary_collision() {
        let keypair = MlDsa65KeyPair::generate();
        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        let p1 = AfirReceipt::compute_signing_payload(
            "ab",
            7,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "c",
            &d1,
            &d2,
            &d3,
            &keypair.public,
        )
        .unwrap();
        let p2 = AfirReceipt::compute_signing_payload(
            "a",
            7,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "bc",
            &d1,
            &d2,
            &d3,
            &keypair.public,
        )
        .unwrap();
        assert_ne!(p1, p2);

        // Shifting boundary on an actually signed receipt must fail verification
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);
        let mut shifted = signer
            .issue_receipt("ab", 7, TEST_TIMESTAMP, TEST_NONCE, "c", d1, d2, d3)
            .unwrap();
        shifted.session_id = "a".into();
        shifted.model_weights_cid = "bc".into();
        assert!(matches!(
            AfirVerifier::verify_offline(&shifted, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));
    }

    #[test]
    fn test_afir_verifier_rejects_forged_mldsa65_signature() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let input_digest = hash_blake3(b"prompt");
        let output_digest = hash_blake3(b"reply");
        let inference_root = hash_blake3(b"root");

        let payload = AfirReceipt::compute_signing_payload(
            "sess-forged",
            1,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "cid-1",
            &input_digest,
            &output_digest,
            &inference_root,
            &keypair.public,
        )
        .unwrap();
        let digest = hash_blake3(&payload);

        let mut forged_sig = vec![0u8; MLDSA65_SIGNATURE_LEN];
        forged_sig[..32].copy_from_slice(digest.as_bytes());
        forged_sig[32..32 + keypair.public.key_bytes.len()]
            .copy_from_slice(&keypair.public.key_bytes);

        let forged_receipt = AfirReceipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-forged".into(),
            sequence_number: 1,
            timestamp: TEST_TIMESTAMP,
            nonce: TEST_NONCE,
            model_weights_cid: "cid-1".into(),
            input_digest,
            output_digest,
            inference_root,
            signer_public_key: keypair.public.clone(),
            signature: MlDsa65Signature {
                sig_bytes: forged_sig,
            },
        };

        assert!(matches!(
            AfirVerifier::verify_offline(&forged_receipt, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));
    }

    #[test]
    fn test_afir_replay_protection_blocks_nonce_sequence_and_timestamp_violations() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);
        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        let mut guard = AfirReplayGuard::new(AfirReplayPolicy {
            max_receipt_age_secs: 60,
            max_clock_skew_secs: 10,
            max_tracked_nonces: 1024,
        });

        // 1. Valid receipt #1 accepted
        let r1 = signer
            .issue_receipt("sess-rp", 1, TEST_TIMESTAMP, [0x01; 16], "cid", d1, d2, d3)
            .unwrap();
        assert!(AfirVerifier::verify_with_replay_protection(
            &r1,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP + 5
        )
        .is_ok());

        // 2. Exact replay of r1 blocked by ReplayedNonce
        assert!(matches!(
            AfirVerifier::verify_with_replay_protection(
                &r1,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP + 6
            ),
            Err(VerificationError::ReplayedNonce)
        ));

        // 3. Different session with reused nonce blocked by ReplayedNonce
        let r_reused_nonce = signer
            .issue_receipt(
                "sess-other",
                1,
                TEST_TIMESTAMP,
                [0x01; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_protection(
                &r_reused_nonce,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP + 6
            ),
            Err(VerificationError::ReplayedNonce)
        ));

        // 4. Sequence regression (seq=1 again or seq=0) with fresh nonce blocked
        let r_reg = signer
            .issue_receipt(
                "sess-rp",
                1,
                TEST_TIMESTAMP + 1,
                [0x02; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_protection(
                &r_reg,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP + 6
            ),
            Err(VerificationError::SequenceRegression {
                last_accepted: 1,
                received: 1,
                ..
            })
        ));

        // 5. Expired timestamp blocked
        let r_old = signer
            .issue_receipt(
                "sess-rp",
                2,
                TEST_TIMESTAMP - 120,
                [0x03; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_protection(
                &r_old,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP
            ),
            Err(VerificationError::TimestampOutOfWindow { .. })
        ));

        // 6. Future skewed timestamp blocked
        let r_future = signer
            .issue_receipt(
                "sess-rp",
                2,
                TEST_TIMESTAMP + 60,
                [0x04; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_protection(
                &r_future,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP
            ),
            Err(VerificationError::TimestampOutOfWindow { .. })
        ));

        // 7. Monotonic seq=2 with fresh nonce inside window accepted and synced via snapshot
        let r2 = signer
            .issue_receipt(
                "sess-rp",
                2,
                TEST_TIMESTAMP + 2,
                [0x05; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(AfirVerifier::verify_with_replay_protection(
            &r2,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP + 5
        )
        .is_ok());

        let snapshot = guard.snapshot();
        let mut peer_guard = AfirReplayGuard::new(guard.policy().clone());
        peer_guard.merge_snapshot(&snapshot);
        assert_eq!(peer_guard.last_sequence("sess-rp"), Some(2));
        assert!(peer_guard.has_seen_nonce(&[0x01; 16]));
        assert!(peer_guard.has_seen_nonce(&[0x05; 16]));
    }
}
