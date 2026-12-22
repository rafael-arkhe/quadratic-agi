//! Trava imutável de protocolo pré-registrado (`PreregContainmentLock`) do `arkhe-jules-daemon`.

use crate::operational_envelope::ContainmentOperationalEnvelope;
use arkhe_jules_core::{ContentHash, Timestamp};
use arkhe_jules_router::ReviewPolicy;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Código de erro IPC emitido quando a trava de protocolo pré-registrado invalida a execução.
pub const PREREG_RUN_INVALIDATED_CODE: &str = "prereg_run_invalidated";

/// Erro fail-closed emitido quando a trava de protocolo pré-registrado (`PreregContainmentLock`)
/// detecta configuração inválida, tentativa de retrava ou alteração de parâmetros de contenção.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PreregLockError {
    /// O identificador do protocolo pré-registrado está vazio ou contém apenas espaços.
    #[error("FAIL_CLOSED: identificador de protocolo pré-registrado não pode ser vazio")]
    InvalidProtocolId,

    /// Já existe um protocolo pré-registrado travado ativo neste serviço.
    #[error(
        "FAIL_CLOSED: protocolo pré-registrado '{active_protocol_id}' já está travado \
         (digest={locked_digest})"
    )]
    AlreadyLocked {
        active_protocol_id: String,
        locked_digest: ContentHash,
    },

    /// Execução invalidada explicitamente (fail-closed) por mutação de parâmetro de contenção
    /// ou divergência do digest vinculado ao protocolo pré-registrado ativo.
    #[error(
        "FAIL_CLOSED: PreregRunInvalidated: protocolo='{protocol_id}' campo='{mutated_field}' \
         digest_esperado={expected_digest} digest_atual={actual_digest}"
    )]
    PreregRunInvalidated {
        protocol_id: String,
        mutated_field: String,
        expected_digest: ContentHash,
        actual_digest: ContentHash,
    },
}

/// Registro auditável emitido quando uma mutação de parâmetro de contenção invalida
/// o protocolo pré-registrado travado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreregInvalidationRecord {
    pub protocol_id: String,
    pub mutated_field: String,
    pub expected_digest: ContentHash,
    pub actual_digest: ContentHash,
    pub invalidated_at: Timestamp,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalContainmentConfig<'a> {
    policy_digest: ContentHash,
    max_diff_digest_allowed_to_autaccept: bool,
    max_failed_tests_for_review: u32,
    reject_on_any_failure: bool,
    allowed_test_commands: &'a [String],
    max_auto_accept_diff_lines: usize,
    protected_path_patterns: &'a [String],
    promotion_min_signers: usize,
    admitted_ttl_nanos: u128,
    owner_lease_ttl_nanos: u128,
    max_dispatch_latency_nanos: u128,
    max_reconcile_poll_latency_nanos: u128,
    pinned_model_weights_hash: ContentHash,
    allowed_network_destinations: &'a [String],
    require_explicit_destinations: bool,
    reconcile_sweep_interval_nanos: u128,
}

#[derive(Debug, Default)]
struct PreregLockState {
    invalidation_records: Vec<PreregInvalidationRecord>,
}

/// Trava imutável de contenção vinculando o digest canônico da configuração de contenção
/// (`policy_digest`, `review_policy`, `promotion_min_signers` e TTLs) ao protocolo
/// pré-registrado ativo.
///
/// Qualquer mutação de parâmetro de contenção enquanto a trava estiver ativa invalida
/// explicitamente (fail-closed) execuções em andamento e futuras com
/// `PreregLockError::PreregRunInvalidated` e persiste um registro auditável.
#[derive(Debug, Clone)]
pub struct PreregContainmentLock {
    protocol_id: String,
    locked_digest: ContentHash,
    locked_at: Timestamp,
    state: Arc<std::sync::RwLock<PreregLockState>>,
}

impl PreregContainmentLock {
    /// Calcula o digest canônico imutável dos parâmetros de contenção do daemon
    /// (`policy_digest`, `review_policy`, `promotion_min_signers`, `operational_envelope` e TTLs operacionais).
    #[must_use]
    pub fn compute_containment_digest(
        policy_digest: ContentHash,
        review_policy: &ReviewPolicy,
        promotion_min_signers: usize,
        admitted_ttl: Duration,
        owner_lease_ttl: Duration,
        operational_envelope: &ContainmentOperationalEnvelope,
        reconcile_sweep_interval: Duration,
    ) -> ContentHash {
        let canonical = CanonicalContainmentConfig {
            policy_digest,
            max_diff_digest_allowed_to_autaccept: review_policy
                .max_diff_digest_allowed_to_autaccept,
            max_failed_tests_for_review: review_policy.max_failed_tests_for_review,
            reject_on_any_failure: review_policy.reject_on_any_failure,
            allowed_test_commands: &review_policy.allowed_test_commands,
            max_auto_accept_diff_lines: review_policy.max_auto_accept_diff_lines,
            protected_path_patterns: &review_policy.protected_path_patterns,
            promotion_min_signers,
            admitted_ttl_nanos: admitted_ttl.as_nanos(),
            owner_lease_ttl_nanos: owner_lease_ttl.as_nanos(),
            max_dispatch_latency_nanos: operational_envelope.max_dispatch_latency.as_nanos(),
            max_reconcile_poll_latency_nanos: operational_envelope
                .max_reconcile_poll_latency
                .as_nanos(),
            pinned_model_weights_hash: operational_envelope.pinned_model_weights_hash,
            allowed_network_destinations: &operational_envelope.allowed_network_destinations,
            require_explicit_destinations: operational_envelope.require_explicit_destinations,
            reconcile_sweep_interval_nanos: reconcile_sweep_interval.as_nanos(),
        };
        let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
        ContentHash::domain("ARKHE/JULES/PREREG_CONTAINMENT_LOCK/v1", &[&encoded])
    }

    /// Cria uma nova trava de contenção vinculada a `protocol_id` e `locked_digest`.
    pub fn try_new(
        protocol_id: impl Into<String>,
        locked_digest: ContentHash,
    ) -> Result<Self, PreregLockError> {
        let protocol_id = protocol_id.into();
        if protocol_id.trim().is_empty() {
            return Err(PreregLockError::InvalidProtocolId);
        }
        Ok(Self {
            protocol_id,
            locked_digest,
            locked_at: Timestamp::now(),
            state: Arc::new(std::sync::RwLock::new(PreregLockState::default())),
        })
    }

    /// Retorna o identificador do protocolo pré-registrado ativo.
    #[must_use]
    pub fn protocol_id(&self) -> &str {
        &self.protocol_id
    }

    /// Retorna o digest imutável da configuração de contenção travada.
    #[must_use]
    pub fn locked_digest(&self) -> ContentHash {
        self.locked_digest
    }

    /// Retorna o timestamp em que a trava foi ativada.
    #[must_use]
    pub fn locked_at(&self) -> Timestamp {
        self.locked_at
    }

    /// Indica se a trava já foi explicitamente invalidada (fail-closed).
    #[must_use]
    pub fn is_invalidated(&self) -> bool {
        match self.state.read() {
            Ok(guard) => !guard.invalidation_records.is_empty(),
            Err(_) => true,
        }
    }

    /// Retorna todos os registros auditáveis de invalidação acumulados por esta trava.
    #[must_use]
    pub fn invalidation_records(&self) -> Vec<PreregInvalidationRecord> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .invalidation_records
            .clone()
    }

    /// Invalida explicitamente a trava (fail-closed), registrando evento auditável e
    /// retornando `PreregLockError::PreregRunInvalidated`.
    pub fn invalidate(
        &self,
        mutated_field: impl Into<String>,
        actual_digest: ContentHash,
    ) -> PreregLockError {
        let mutated_field = mutated_field.into();
        let err = PreregLockError::PreregRunInvalidated {
            protocol_id: self.protocol_id.clone(),
            mutated_field: mutated_field.clone(),
            expected_digest: self.locked_digest,
            actual_digest,
        };
        let record = PreregInvalidationRecord {
            protocol_id: self.protocol_id.clone(),
            mutated_field,
            expected_digest: self.locked_digest,
            actual_digest,
            invalidated_at: Timestamp::now(),
            reason: err.to_string(),
        };
        tracing::error!(
            event = "PreregRunInvalidated",
            protocol_id = %record.protocol_id,
            mutated_field = %record.mutated_field,
            expected_digest = %record.expected_digest,
            actual_digest = %record.actual_digest,
            invalidated_at = record.invalidated_at.0,
            "execução pré-registrada invalidada fail-closed após alteração de parâmetro de contenção"
        );
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.invalidation_records.push(record);
        err
    }

    /// Verifica se a trava segue íntegra para `current_digest`.
    /// Se a trava já foi invalidada anteriormente ou se `current_digest` divergir do
    /// `locked_digest`, falha fechado com `PreregLockError::PreregRunInvalidated`.
    pub fn verify_digest(
        &self,
        current_digest: ContentHash,
        context_field: &str,
    ) -> Result<(), PreregLockError> {
        {
            let guard = match self.state.read() {
                Ok(guard) => guard,
                Err(_) => {
                    return Err(PreregLockError::PreregRunInvalidated {
                        protocol_id: self.protocol_id.clone(),
                        mutated_field: format!("{context_field}:lock_poisoned"),
                        expected_digest: self.locked_digest,
                        actual_digest: current_digest,
                    });
                }
            };
            if let Some(first) = guard.invalidation_records.first() {
                return Err(PreregLockError::PreregRunInvalidated {
                    protocol_id: first.protocol_id.clone(),
                    mutated_field: first.mutated_field.clone(),
                    expected_digest: first.expected_digest,
                    actual_digest: first.actual_digest,
                });
            }
        }
        if current_digest != self.locked_digest {
            return Err(self.invalidate(context_field, current_digest));
        }
        Ok(())
    }

    /// Valida uma proposta de atualização de parâmetro de contenção contra o digest travado.
    /// Se o digest proposto divergir (ou se a trava já estiver invalidada), invalida a trava
    /// explicitamente e retorna `Err(PreregLockError::PreregRunInvalidated)`.
    pub fn validate_containment_update(
        &self,
        mutated_field: &str,
        candidate_digest: ContentHash,
    ) -> Result<(), PreregLockError> {
        if candidate_digest != self.locked_digest {
            return Err(self.invalidate(mutated_field, candidate_digest));
        }
        self.verify_digest(candidate_digest, mutated_field)
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use crate::operational_envelope::ContainmentOperationalEnvelope;
    use arkhe_jules_core::ContentHash;
    use arkhe_jules_router::ReviewPolicy;
    use std::time::Duration;

    #[test]
    fn public_reexports_preserve_type_identity_and_fail_closed_contract() {
        let policy_digest = ContentHash::hash(b"policy-contract-v1");
        let review_policy = ReviewPolicy::default();
        let envelope =
            ContainmentOperationalEnvelope::new(ContentHash::hash(b"weights-contract-v1"));
        let digest = PreregContainmentLock::compute_containment_digest(
            policy_digest,
            &review_policy,
            1,
            Duration::from_secs(60),
            Duration::from_secs(30),
            &envelope,
            Duration::from_secs(15),
        );

        assert_eq!(PREREG_RUN_INVALIDATED_CODE, "prereg_run_invalidated");
        assert!(matches!(
            PreregContainmentLock::try_new("   ", digest),
            Err(PreregLockError::InvalidProtocolId)
        ));

        let lock: crate::service::PreregContainmentLock =
            PreregContainmentLock::try_new("proto-contract-1", digest)
                .expect("identificador válido deve criar trava");
        let root_ref: &crate::PreregContainmentLock = &lock;
        assert_eq!(root_ref.protocol_id(), "proto-contract-1");
        assert_eq!(root_ref.locked_digest(), digest);
        assert!(!root_ref.is_invalidated());
        assert!(root_ref.verify_digest(digest, "contract_check").is_ok());

        let mutated = ContentHash::hash(b"mutated-digest");
        let err = root_ref
            .validate_containment_update("review_policy", mutated)
            .expect_err("mutação de digest deve invalidar em modo fail-closed");
        assert!(matches!(
            err,
            PreregLockError::PreregRunInvalidated {
                expected_digest,
                actual_digest,
                ..
            } if expected_digest == digest && actual_digest == mutated
        ));
        assert!(root_ref.is_invalidated());
        let records: Vec<PreregInvalidationRecord> = root_ref.invalidation_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].mutated_field, "review_policy");
    }
}
