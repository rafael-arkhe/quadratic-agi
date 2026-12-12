use std::collections::{HashMap, HashSet, VecDeque};

use crate::receipt::{AfirReceipt, ReceiptError, AFIR_RECEIPT_VERSION};
use arkhe_crypto::MlDsa65PublicKey;
use serde::{Deserialize, Serialize};

/// Política de proteção contra replay para verificação de recibos AFiR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayPolicy {
    /// Número máximo de nonces ativos mantidos por `session_id`.
    pub max_nonces_per_session: usize,
    /// Número máximo de sessões rastreadas simultaneamente no cache.
    pub max_sessions: usize,
    /// Tolerância máxima de atraso do `timestamp` em relação ao relógio atual (em segundos).
    pub max_past_skew_secs: u64,
    /// Tolerância máxima de avanço do `timestamp` no futuro (em segundos).
    pub max_future_skew_secs: u64,
}

impl ReplayPolicy {
    pub fn new(
        max_nonces_per_session: usize,
        max_sessions: usize,
        max_past_skew_secs: u64,
        max_future_skew_secs: u64,
    ) -> Self {
        Self {
            max_nonces_per_session,
            max_sessions,
            max_past_skew_secs,
            max_future_skew_secs,
        }
    }

    pub fn validate(&self) -> Result<(), VerificationError> {
        if self.max_nonces_per_session == 0 || self.max_sessions == 0 {
            return Err(VerificationError::InvalidReplayPolicy);
        }
        Ok(())
    }
}

impl Default for ReplayPolicy {
    fn default() -> Self {
        Self {
            max_nonces_per_session: 1024,
            max_sessions: 1024,
            max_past_skew_secs: 300,
            max_future_skew_secs: 30,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct SessionNonceWindow {
    order: VecDeque<[u8; 16]>,
    seen: HashSet<[u8; 16]>,
}

impl SessionNonceWindow {
    fn contains(&self, nonce: &[u8; 16]) -> bool {
        self.seen.contains(nonce)
    }

    fn insert(&mut self, nonce: [u8; 16], max_entries: usize) {
        if self.seen.insert(nonce) {
            self.order.push_back(nonce);
            while self.order.len() > max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.seen.remove(&evicted);
                }
            }
        }
    }
}

/// Serializable replay-protection snapshot for synchronizing state across `hyperspace-node` peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReplaySnapshot {
    pub seen_nonces_by_session: HashMap<String, Vec<[u8; 16]>>,
    pub last_sequence_by_session: HashMap<String, u64>,
}

/// Guarda de replay com cache limitado de nonces por `session_id` e validação de janela temporal.
#[derive(Clone, Debug)]
pub struct AfirReplayGuard {
    policy: ReplayPolicy,
    session_order: VecDeque<String>,
    sessions: HashMap<String, SessionNonceWindow>,
    last_sequence_by_session: HashMap<String, u64>,
}

impl AfirReplayGuard {
    pub fn new(policy: ReplayPolicy) -> Self {
        Self {
            policy,
            session_order: VecDeque::new(),
            sessions: HashMap::new(),
            last_sequence_by_session: HashMap::new(),
        }
    }

    pub fn policy(&self) -> &ReplayPolicy {
        &self.policy
    }

    pub fn tracked_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub fn tracked_nonces_for_session(&self, session_id: &str) -> usize {
        self.sessions
            .get(session_id)
            .map(|window| window.seen.len())
            .unwrap_or(0)
    }

    fn check_timestamp(
        &self,
        receipt_timestamp: u64,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        let min_allowed = now_unix_secs.saturating_sub(self.policy.max_past_skew_secs);
        if receipt_timestamp < min_allowed {
            return Err(VerificationError::ExpiredTimestamp {
                timestamp: receipt_timestamp,
                now_unix_secs,
                max_past_skew_secs: self.policy.max_past_skew_secs,
            });
        }

        let max_allowed = now_unix_secs.saturating_add(self.policy.max_future_skew_secs);
        if receipt_timestamp > max_allowed {
            return Err(VerificationError::FutureTimestamp {
                timestamp: receipt_timestamp,
                now_unix_secs,
                max_future_skew_secs: self.policy.max_future_skew_secs,
            });
        }

        Ok(())
    }

    /// Validates timestamp window and nonce uniqueness without mutating state.
    pub fn check_receipt(
        &self,
        receipt: &AfirReceipt,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        self.policy.validate()?;
        self.check_timestamp(receipt.timestamp, now_unix_secs)?;

        if let Some(window) = self.sessions.get(&receipt.session_id) {
            if window.contains(&receipt.nonce) {
                return Err(VerificationError::ReplayedNonce {
                    session_id: receipt.session_id.clone(),
                });
            }
        }
        if let Some(&last_seq) = self.last_sequence_by_session.get(&receipt.session_id) {
            if receipt.sequence_number <= last_seq {
                return Err(VerificationError::ReplayedNonce {
                    session_id: receipt.session_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Commits a verified receipt into the replay guard state.
    pub fn record_accepted(&mut self, receipt: &AfirReceipt) {
        if !self.sessions.contains_key(&receipt.session_id) {
            while self.sessions.len() >= self.policy.max_sessions {
                if let Some(evicted_session) = self.session_order.pop_front() {
                    self.sessions.remove(&evicted_session);
                    self.last_sequence_by_session.remove(&evicted_session);
                } else {
                    break;
                }
            }
            self.session_order.push_back(receipt.session_id.clone());
            self.sessions
                .insert(receipt.session_id.clone(), SessionNonceWindow::default());
        }

        if let Some(window) = self.sessions.get_mut(&receipt.session_id) {
            window.insert(receipt.nonce, self.policy.max_nonces_per_session);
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
        let seen_nonces_by_session = self
            .sessions
            .iter()
            .map(|(session_id, window)| {
                (session_id.clone(), window.order.iter().copied().collect())
            })
            .collect();
        AfirReplaySnapshot {
            seen_nonces_by_session,
            last_sequence_by_session: self.last_sequence_by_session.clone(),
        }
    }

    /// Merges a peer replay snapshot into the local guard (idempotent).
    pub fn merge_snapshot(&mut self, snapshot: &AfirReplaySnapshot) {
        for (session_id, nonces) in &snapshot.seen_nonces_by_session {
            if !self.sessions.contains_key(session_id) {
                while self.sessions.len() >= self.policy.max_sessions {
                    if let Some(evicted_session) = self.session_order.pop_front() {
                        self.sessions.remove(&evicted_session);
                        self.last_sequence_by_session.remove(&evicted_session);
                    } else {
                        break;
                    }
                }
                self.session_order.push_back(session_id.clone());
                self.sessions
                    .insert(session_id.clone(), SessionNonceWindow::default());
            }
            if let Some(window) = self.sessions.get_mut(session_id) {
                for nonce in nonces {
                    window.insert(*nonce, self.policy.max_nonces_per_session);
                }
            }
        }
        for (session_id, &seq) in &snapshot.last_sequence_by_session {
            let entry = self
                .last_sequence_by_session
                .entry(session_id.clone())
                .or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
    }

    /// Verifica e registra o nonce de um recibo já autenticado criptograficamente.
    pub fn check_and_record(
        &mut self,
        receipt: &AfirReceipt,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        self.check_receipt(receipt, now_unix_secs)?;
        self.record_accepted(receipt);
        Ok(())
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

    /// Verifica assinatura ML-DSA-65, chave confiável, janela de `timestamp` e unicidade de `nonce` por `session_id`.
    ///
    /// A assinatura é verificada antes de mutar o cache de replay para impedir envenenamento por recibos forjados.
    pub fn verify_with_replay_guard(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
        replay_guard: &mut AfirReplayGuard,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        Self::verify_offline(receipt, trusted_keys)?;
        replay_guard.check_and_record(receipt, now_unix_secs)
    }

    /// Alias for `verify_with_replay_guard` used by `hyperspace-node` P2P replication.
    pub fn verify_with_replay_protection(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
        replay_guard: &mut AfirReplayGuard,
        now_unix_secs: u64,
    ) -> Result<(), VerificationError> {
        Self::verify_with_replay_guard(receipt, trusted_keys, replay_guard, now_unix_secs)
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
    #[error(
        "Política de replay inválida: capacidade do cache de nonces ou sessões não pode ser zero"
    )]
    InvalidReplayPolicy,
    #[error("Nonce AFiR reutilizado na sessão '{session_id}'")]
    ReplayedNonce { session_id: String },
    #[error("Timestamp do recibo AFiR ({timestamp}) expirado para o instante {now_unix_secs} (tolerância máxima: {max_past_skew_secs}s)")]
    ExpiredTimestamp {
        timestamp: u64,
        now_unix_secs: u64,
        max_past_skew_secs: u64,
    },
    #[error("Timestamp do recibo AFiR ({timestamp}) está além da tolerância futura para o instante {now_unix_secs} (tolerância máxima: {max_future_skew_secs}s)")]
    FutureTimestamp {
        timestamp: u64,
        now_unix_secs: u64,
        max_future_skew_secs: u64,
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
    fn test_afir_replay_guard_rejects_duplicate_nonce_and_out_of_window_timestamps() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        let mut guard = AfirReplayGuard::new(ReplayPolicy::new(2, 2, 60, 10));

        let r1 = signer
            .issue_receipt("sess-a", 1, TEST_TIMESTAMP, [0x11; 16], "cid", d1, d2, d3)
            .unwrap();
        assert!(AfirVerifier::verify_with_replay_guard(
            &r1,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP + 5
        )
        .is_ok());

        // Same nonce in same session must be rejected
        assert!(matches!(
            AfirVerifier::verify_with_replay_guard(
                &r1,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP + 6
            ),
            Err(VerificationError::ReplayedNonce { ref session_id }) if session_id == "sess-a"
        ));

        // Same nonce in a different session is allowed
        let r_other_session = signer
            .issue_receipt("sess-b", 1, TEST_TIMESTAMP, [0x11; 16], "cid", d1, d2, d3)
            .unwrap();
        assert!(AfirVerifier::verify_with_replay_guard(
            &r_other_session,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP + 6
        )
        .is_ok());

        // Expired timestamp must be rejected
        let r_expired = signer
            .issue_receipt(
                "sess-a",
                2,
                TEST_TIMESTAMP - 120,
                [0x22; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_guard(
                &r_expired,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP
            ),
            Err(VerificationError::ExpiredTimestamp { .. })
        ));

        // Future timestamp beyond skew must be rejected
        let r_future = signer
            .issue_receipt(
                "sess-a",
                3,
                TEST_TIMESTAMP + 30,
                [0x33; 16],
                "cid",
                d1,
                d2,
                d3,
            )
            .unwrap();
        assert!(matches!(
            AfirVerifier::verify_with_replay_guard(
                &r_future,
                &trusted_keys,
                &mut guard,
                TEST_TIMESTAMP
            ),
            Err(VerificationError::FutureTimestamp { .. })
        ));

        // Bounded per-session nonce eviction: max_nonces_per_session = 2
        let r2 = signer
            .issue_receipt("sess-a", 4, TEST_TIMESTAMP, [0x44; 16], "cid", d1, d2, d3)
            .unwrap();
        let r3 = signer
            .issue_receipt("sess-a", 5, TEST_TIMESTAMP, [0x55; 16], "cid", d1, d2, d3)
            .unwrap();
        assert!(AfirVerifier::verify_with_replay_guard(
            &r2,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP
        )
        .is_ok());
        assert!(AfirVerifier::verify_with_replay_guard(
            &r3,
            &trusted_keys,
            &mut guard,
            TEST_TIMESTAMP
        )
        .is_ok());
        assert_eq!(guard.tracked_nonces_for_session("sess-a"), 2);

        // Zero-capacity replay policy fails closed
        let mut bad_guard = AfirReplayGuard::new(ReplayPolicy::new(0, 10, 60, 10));
        assert!(matches!(
            AfirVerifier::verify_with_replay_guard(
                &r3,
                &trusted_keys,
                &mut bad_guard,
                TEST_TIMESTAMP
            ),
            Err(VerificationError::InvalidReplayPolicy)
        ));
    }
}
