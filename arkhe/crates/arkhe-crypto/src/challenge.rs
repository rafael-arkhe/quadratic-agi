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
        let mut map = self
            .challenges
            .lock()
            .map_err(|_| ChallengeError::LockPoisoned)?;

        if map.len() >= self.max_pending {
            map.retain(|_, ch| ch.expires_at >= current_epoch);
            if map.len() >= self.max_pending {
                return Err(ChallengeError::CapacityExceeded {
                    max_pending: self.max_pending,
                });
            }
        }

        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let challenge = Challenge {
            nonce,
            recipient,
            expires_at: current_epoch.saturating_add(ttl_epochs),
        };
        map.insert(nonce, challenge.clone());
        Ok(challenge)
    }

    pub fn issue(&self, recipient: [u8; 32], ttl_epochs: u64, current_epoch: u64) -> Challenge {
        self.try_issue(recipient, ttl_epochs, current_epoch)
            .expect("falha ao emitir desafio em ChallengeIssuer")
    }

    pub fn validate(
        &self,
        nonce: &[u8; 32],
        recipient: &[u8; 32],
        current_epoch: u64,
    ) -> Option<Challenge> {
        let Ok(map) = self.challenges.lock() else {
            return None;
        };
        let ch = map.get(nonce)?;
        if ch.is_valid(current_epoch, recipient) {
            Some(ch.clone())
        } else {
            None
        }
    }

    pub fn consume(&self, nonce: &[u8; 32]) -> bool {
        let Ok(mut map) = self.challenges.lock() else {
            return false;
        };
        map.remove(nonce).is_some()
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
    use std::sync::Arc;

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

    #[test]
    fn try_issue_enforces_max_pending_and_prunes_expired_under_saturation() {
        let issuer = ChallengeIssuer::with_max_pending(2);
        let recipient = [3u8; 32];

        let ch1 = issuer
            .try_issue(recipient, 5, 10)
            .expect("primeiro desafio deve ser emitido");
        let ch2 = issuer
            .try_issue(recipient, 5, 10)
            .expect("segundo desafio deve ser emitido");
        assert_ne!(ch1.nonce, ch2.nonce);

        assert_eq!(
            issuer
                .try_issue(recipient, 5, 15)
                .expect_err("emissão acima de max_pending deve falhar"),
            ChallengeError::CapacityExceeded { max_pending: 2 }
        );

        // Na época 16, ch1 e ch2 expiraram (expires_at == 15 < 16) e devem ser podados sob saturação.
        let ch3 = issuer
            .try_issue(recipient, 5, 16)
            .expect("poda de expirados deve liberar espaço");
        assert!(issuer.validate(&ch3.nonce, &recipient, 16).is_some());
        assert!(issuer.validate(&ch1.nonce, &recipient, 16).is_none());
        assert!(issuer.validate(&ch2.nonce, &recipient, 16).is_none());
    }

    #[test]
    fn zero_capacity_fails_closed() {
        let issuer = ChallengeIssuer::with_max_pending(0);
        assert_eq!(issuer.max_pending(), 0);
        assert_eq!(
            issuer
                .try_issue([4u8; 32], 5, 10)
                .expect_err("capacidade zero deve falhar fechado"),
            ChallengeError::CapacityExceeded { max_pending: 0 }
        );
    }

    #[test]
    fn epoch_addition_saturates_without_overflow() {
        let issuer = ChallengeIssuer::new();
        let recipient = [5u8; 32];
        let ch = issuer
            .try_issue(recipient, 100, u64::MAX - 5)
            .expect("soma de épocas deve saturar em u64::MAX");
        assert_eq!(ch.expires_at, u64::MAX);
        assert!(issuer.validate(&ch.nonce, &recipient, u64::MAX).is_some());
    }

    #[test]
    fn poisoned_mutex_fails_closed_on_issue_validate_and_consume() {
        let issuer = Arc::new(ChallengeIssuer::new());
        let recipient = [6u8; 32];
        let ch = issuer
            .try_issue(recipient, 10, 10)
            .expect("emissão inicial deve funcionar");

        let poisoned_ref = Arc::clone(&issuer);
        let handle = std::thread::spawn(move || {
            let _guard = poisoned_ref.challenges.lock().expect("adquirir lock");
            panic!("envenenamento intencional do mutex para teste fail-closed");
        });
        assert!(handle.join().is_err());

        assert_eq!(
            issuer
                .try_issue(recipient, 10, 10)
                .expect_err("mutex envenenado deve falhar fechado"),
            ChallengeError::LockPoisoned
        );
        assert!(issuer.validate(&ch.nonce, &recipient, 10).is_none());
        assert!(!issuer.consume(&ch.nonce));
    }
}
