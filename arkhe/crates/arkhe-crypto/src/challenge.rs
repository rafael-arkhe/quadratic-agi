//! Emissão de desafios de atestação com expiração e destinatário.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::sync::Mutex;

/// Limite padrão de desafios pendentes em memória para evitar crescimento ilimitado.
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 4096;

/// Erros operacionais fail-closed retornados por [`ChallengeIssuer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    /// Limite máximo de desafios pendentes ativos foi atingido.
    CapacityExceeded,
    /// Mutex interno envenenado após panic em outra thread.
    LockPoisoned,
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded => {
                write!(f, "limite máximo de desafios pendentes atingido")
            }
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

struct ChallengeState {
    active: HashMap<[u8; 32], Challenge>,
    expiry_heap: BinaryHeap<Reverse<(u64, [u8; 32])>>,
}

impl ChallengeState {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
        }
    }

    /// Poda desafios expirados em `O(log N)` amortizado e compacta tombstones se o heap crescer além de `2 * max_pending`.
    fn prune_expired(&mut self, current_epoch: u64, max_pending: usize) {
        while let Some(&Reverse((expires_at, _))) = self.expiry_heap.peek() {
            if expires_at >= current_epoch {
                break;
            }
            if let Some(Reverse((_, nonce))) = self.expiry_heap.pop() {
                if let Some(existing) = self.active.get(&nonce) {
                    if existing.expires_at < current_epoch {
                        self.active.remove(&nonce);
                    }
                }
            }
        }

        if self.expiry_heap.len() > max_pending.saturating_mul(2) {
            self.expiry_heap = self
                .active
                .iter()
                .map(|(&nonce, ch)| Reverse((ch.expires_at, nonce)))
                .collect();
        }
    }
}

pub struct ChallengeIssuer {
    state: Mutex<ChallengeState>,
    max_pending: usize,
}

impl ChallengeIssuer {
    pub fn new() -> Self {
        Self::with_max_pending(DEFAULT_MAX_PENDING_CHALLENGES)
    }

    /// Cria um emissor com limite explícito de desafios pendentes ativos.
    pub fn with_max_pending(max_pending: usize) -> Self {
        Self {
            state: Mutex::new(ChallengeState::new()),
            max_pending,
        }
    }

    /// Retorna o limite máximo configurado de desafios pendentes ativos.
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    /// Emite um desafio respeitando o teto de capacidade e falhando fechado sob lock envenenado.
    pub fn try_issue(
        &self,
        recipient: [u8; 32],
        ttl_epochs: u64,
        current_epoch: u64,
    ) -> Result<Challenge, ChallengeError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ChallengeError::LockPoisoned)?;
        state.prune_expired(current_epoch, self.max_pending);

        if state.active.len() >= self.max_pending {
            return Err(ChallengeError::CapacityExceeded);
        }

        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let expires_at = current_epoch.saturating_add(ttl_epochs);
        let challenge = Challenge {
            nonce,
            recipient,
            expires_at,
        };
        state.active.insert(nonce, challenge.clone());
        state.expiry_heap.push(Reverse((expires_at, nonce)));
        Ok(challenge)
    }

    pub fn issue(&self, recipient: [u8; 32], ttl_epochs: u64, current_epoch: u64) -> Challenge {
        self.try_issue(recipient, ttl_epochs, current_epoch)
            .expect("falha ao emitir desafio em ChallengeIssuer::issue")
    }

    pub fn validate(
        &self,
        nonce: &[u8; 32],
        recipient: &[u8; 32],
        current_epoch: u64,
    ) -> Option<Challenge> {
        let state = self.state.lock().ok()?;
        let ch = state.active.get(nonce)?;
        if ch.is_valid(current_epoch, recipient) {
            Some(ch.clone())
        } else {
            None
        }
    }

    pub fn consume(&self, nonce: &[u8; 32]) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.active.remove(nonce).is_some()
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn poison_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    if let Ok(_guard) = self.state.lock() {
                        panic!("envenenamento intencional de mutex para teste");
                    }
                })
                .join();
        });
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

    #[test]
    fn capacity_enforced_and_expired_pruned() {
        let issuer = ChallengeIssuer::with_max_pending(2);
        assert_eq!(issuer.max_pending(), 2);
        let recipient = [3u8; 32];
        let ch1 = issuer.try_issue(recipient, 2, 10).expect("1º desafio");
        let ch2 = issuer.try_issue(recipient, 5, 10).expect("2º desafio");
        assert_eq!(
            issuer.try_issue(recipient, 5, 10).unwrap_err(),
            ChallengeError::CapacityExceeded
        );

        // Na época 13, ch1 (expires_at = 12) deve ser podado e abrir espaço.
        let ch3 = issuer
            .try_issue(recipient, 5, 13)
            .expect("poda de expirados deve liberar vaga");
        assert!(issuer.validate(&ch1.nonce, &recipient, 13).is_none());
        assert!(issuer.validate(&ch2.nonce, &recipient, 13).is_some());
        assert!(issuer.validate(&ch3.nonce, &recipient, 13).is_some());
    }

    #[test]
    fn epoch_saturation_avoids_overflow() {
        let issuer = ChallengeIssuer::with_max_pending(2);
        let recipient = [4u8; 32];
        let ch = issuer
            .try_issue(recipient, 100, u64::MAX)
            .expect("saturação não deve falhar");
        assert_eq!(ch.expires_at, u64::MAX);
        assert!(issuer.validate(&ch.nonce, &recipient, u64::MAX).is_some());
    }

    #[test]
    fn heap_tombstones_compacted_lazily() {
        let max_pending = 4;
        let issuer = ChallengeIssuer::with_max_pending(max_pending);
        let recipient = [5u8; 32];

        for _ in 0..32 {
            let ch = issuer
                .try_issue(recipient, 100, 10)
                .expect("emissão dentro do limite após consumo");
            assert!(issuer.consume(&ch.nonce));
        }

        let state = issuer.state.lock().expect("mutex não envenenado");
        assert!(state.active.is_empty());
        assert!(state.expiry_heap.len() <= max_pending * 2);
    }

    #[test]
    fn poisoned_mutex_fails_closed() {
        let issuer = ChallengeIssuer::with_max_pending(4);
        let recipient = [6u8; 32];
        let ch = issuer.try_issue(recipient, 10, 10).expect("emissão válida");

        issuer.poison_for_test();

        assert_eq!(
            issuer.try_issue(recipient, 10, 10).unwrap_err(),
            ChallengeError::LockPoisoned
        );
        assert!(issuer.validate(&ch.nonce, &recipient, 10).is_none());
        assert!(!issuer.consume(&ch.nonce));
    }

    #[test]
    fn zero_max_pending_always_rejects() {
        let issuer = ChallengeIssuer::with_max_pending(0);
        assert_eq!(issuer.max_pending(), 0);
        assert_eq!(
            issuer.try_issue([7u8; 32], 5, 10).unwrap_err(),
            ChallengeError::CapacityExceeded
        );
    }
}
