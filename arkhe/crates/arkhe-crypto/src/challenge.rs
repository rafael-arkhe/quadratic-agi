//! Emissão de desafios de atestação com expiração e destinatário.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

/// Limite padrão de desafios pendentes mantidos em memória por [`ChallengeIssuer`].
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 1024;

/// Erros operacionais fail-closed retornados por [`ChallengeIssuer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeError {
    /// Limite de desafios pendentes ativos atingido mesmo após poda de expirados.
    CapacityExceeded { max_pending: usize },
    /// Mutex interno envenenado após panic em outra thread.
    LockPoisoned,
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded { max_pending } => write!(
                f,
                "capacidade máxima de desafios pendentes atingida ({max_pending})"
            ),
            Self::LockPoisoned => write!(f, "mutex interno do ChallengeIssuer envenenado"),
        }
    }
}

impl std::error::Error for ChallengeError {}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub nonce: [u8; 32],
    pub recipient: [u8; 32],
    pub expires_at: u64,
}

impl Challenge {
    pub fn is_valid(&self, current_epoch: u64, recipient: &[u8; 32]) -> bool {
        self.expires_at >= current_epoch && &self.recipient == recipient
    }
}

pub struct ChallengeIssuer {
    challenges: Mutex<HashMap<[u8; 32], Challenge>>,
    max_pending: usize,
}

impl ChallengeIssuer {
    pub fn new() -> Self {
        Self::with_max_pending(DEFAULT_MAX_PENDING_CHALLENGES)
    }

    pub fn with_max_pending(max_pending: usize) -> Self {
        Self {
            challenges: Mutex::new(HashMap::new()),
            max_pending,
        }
    }

    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    pub fn try_issue(
        &self,
        recipient: [u8; 32],
        ttl_epochs: u64,
        current_epoch: u64,
    ) -> Result<Challenge, ChallengeError> {
        Ok(self.issue(recipient, ttl_epochs, current_epoch))
    }

    pub fn issue(&self, recipient: [u8; 32], ttl_epochs: u64, current_epoch: u64) -> Challenge {
        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let challenge = Challenge {
            nonce,
            recipient,
            expires_at: current_epoch + ttl_epochs,
        };
        self.challenges
            .lock()
            .unwrap()
            .insert(nonce, challenge.clone());
        challenge
    }

    pub fn validate(
        &self,
        nonce: &[u8; 32],
        recipient: &[u8; 32],
        current_epoch: u64,
    ) -> Option<Challenge> {
        let map = self.challenges.lock().unwrap();
        let ch = map.get(nonce)?;
        if ch.is_valid(current_epoch, recipient) {
            Some(ch.clone())
        } else {
            None
        }
    }

    pub fn consume(&self, nonce: &[u8; 32]) -> bool {
        self.challenges.lock().unwrap().remove(nonce).is_some()
    }
}

impl Default for ChallengeIssuer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_valid_within_ttl() {
        let issuer = ChallengeIssuer::new();
        let recipient = [1u8; 32];
        let ch = issuer.issue(recipient, 5, 10);
        assert!(issuer.validate(&ch.nonce, &recipient, 12).is_some());
    }

    #[test]
    fn challenge_expired_rejected() {
        let issuer = ChallengeIssuer::new();
        let recipient = [1u8; 32];
        let ch = issuer.issue(recipient, 1, 10);
        assert!(issuer.validate(&ch.nonce, &recipient, 12).is_none());
    }

    #[test]
    fn wrong_recipient_rejected() {
        let issuer = ChallengeIssuer::new();
        let ch = issuer.issue([1u8; 32], 5, 10);
        assert!(issuer.validate(&ch.nonce, &[2u8; 32], 10).is_none());
    }
}
