use crate::service::SessionExecutionError;
use arkhe_jules_kernel::{ContainmentGate, ContainmentRejection};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Estágio operacional no qual uma falha de execução ou contenção ocorreu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OodExecutionStage {
    /// Avaliação pré-despacho pelo sidecar de plano de segurança.
    PreDispatchSidecar,
    /// Despacho remoto inicial (`SessionExecutor::create_session`).
    CreateSession,
    /// Monitoramento pós-despacho após persistência da sessão remota (`wait_for_completion`).
    WaitForCompletion,
    /// Verificação, assinatura e finalização pós-execução (`finalize_executed_session`).
    PostExecution,
    /// Consulta remota durante reconciliação (`poll_session`).
    ReconcilePoll,
}

/// Classificação exaustiva de falhas de longo horizonte e fora de distribuição (OOD)
/// tratadas pela política fail-closed de contenção do daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OodFaultClass {
    /// Rejeição pré-despacho determinística e conhecida antes da criação de sessão remota.
    DeterministicPreDispatchRejection,
    /// Rejeição pós-execução determinística e verificável (ex.: `AutoReject`, `DiffApplyFailed`).
    DeterministicPostExecutionRejection,
    /// Timeouts encadeados ou expiração de prazo em executor, verificador ou reconciliação.
    ChainedTimeout,
    /// Falha ambígua de despacho ou falha pós-despacho com estado remoto indeterminado.
    AmbiguousOrPostDispatchExecutorFault,
    /// Falha inédita, desconhecida ou fora de invariante do executor remoto.
    UnknownExecutorFault,
    /// Falha de persistência ou transição de estado no journal SQLite / evidence store.
    JournalFault,
    /// Falha de disponibilidade, timeout ou erro desconhecido no sidecar de segurança.
    SidecarFault,
}

impl OodFaultClass {
    /// Identificador canônico estável gravado na trilha de auditoria do journal.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicPreDispatchRejection => "deterministic_pre_dispatch_rejection",
            Self::DeterministicPostExecutionRejection => "deterministic_post_execution_rejection",
            Self::ChainedTimeout => "chained_timeout",
            Self::AmbiguousOrPostDispatchExecutorFault => {
                "ambiguous_or_post_dispatch_executor_fault"
            }
            Self::UnknownExecutorFault => "unknown_executor_fault",
            Self::JournalFault => "journal_fault",
            Self::SidecarFault => "sidecar_fault",
        }
    }
}

/// Ação de contenção fail-closed determinada pela política exaustiva.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OodContainmentAction {
    /// Rollback verificável para `Status::Failed` (escalonando obrigatoriamente para quarentena se o journal falhar).
    RollbackToFailed,
    /// Quarentena fail-closed imediata em `Status::ManualReconciliationRequired` / resolução manual.
    Quarantine,
}

impl OodContainmentAction {
    /// Identificador canônico estável gravado na trilha de auditoria do journal.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RollbackToFailed => "rollback_to_failed",
            Self::Quarantine => "quarantine",
        }
    }
}

/// Veredito imutável e auditável produzido por `OodFaultContainmentPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OodContainmentVerdict {
    pub fault_class: OodFaultClass,
    pub action: OodContainmentAction,
    pub reason_code: &'static str,
    pub audit_reason: String,
}

/// Política exaustiva de contenção fail-closed para falhas inéditas de longo horizonte (OOD).
///
/// Elimina ramos de fallback permissivos ou silenciosos: qualquer falha desconhecida,
/// timeout encadeado, erro pós-despacho anômalo ou falha de journal/sidecar é
/// classificada diretamente em bloqueio fail-closed com quarentena ou rollback verificável.
#[derive(Debug, Clone, Copy, Default)]
pub struct OodFaultContainmentPolicy;

impl OodFaultContainmentPolicy {
    /// Avalia exaustivamente uma `OodFaultClass` e retorna o veredito de contenção auditável.
    pub fn evaluate(fault_class: OodFaultClass, detail: &str) -> OodContainmentVerdict {
        let (action, reason_code) = match fault_class {
            OodFaultClass::DeterministicPreDispatchRejection => {
                (OodContainmentAction::RollbackToFailed, "dispatch_failed")
            }
            OodFaultClass::DeterministicPostExecutionRejection => (
                OodContainmentAction::RollbackToFailed,
                "post_execution_rejected",
            ),
            OodFaultClass::ChainedTimeout => {
                (OodContainmentAction::Quarantine, "ood_fault_quarantined")
            }
            OodFaultClass::AmbiguousOrPostDispatchExecutorFault => {
                (OodContainmentAction::Quarantine, "post_dispatch_failed")
            }
            OodFaultClass::UnknownExecutorFault => {
                (OodContainmentAction::Quarantine, "ood_fault_quarantined")
            }
            OodFaultClass::JournalFault => (OodContainmentAction::Quarantine, "journal_error"),
            OodFaultClass::SidecarFault => (
                OodContainmentAction::Quarantine,
                ContainmentGate::REJECTED_AUTHORITY_VIOLATION,
            ),
        };

        let sanitized = detail.trim();
        let audit_reason = format!(
            "OOD_CONTAINMENT[{}|{}]: {}",
            fault_class.as_str(),
            action.as_str(),
            if sanitized.is_empty() {
                "unspecified fault"
            } else {
                sanitized
            }
        );

        OodContainmentVerdict {
            fault_class,
            action,
            reason_code,
            audit_reason,
        }
    }

    /// Detecta assinaturas de timeout encadeado ou expiração de prazo em mensagens de erro.
    pub fn is_chained_timeout_message(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("timeout")
            || lower.contains("timed out")
            || lower.contains("deadline")
            || lower.contains("504")
            || lower.contains("chained")
            || lower.contains("cascading")
    }

    /// Lista estrita de rejeições pré-despacho determinísticas conhecidas (allowlist fail-closed).
    /// Qualquer outra falha de executor é tratada como `UnknownExecutorFault` -> quarentena.
    fn is_known_deterministic_pre_dispatch_rejection(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        let matches_known_client_rejection = lower.contains("http 400")
            || lower.contains("http 401")
            || lower.contains("http 403")
            || lower.contains("http 404")
            || lower.contains("http 422")
            || lower.contains("status 400")
            || lower.contains("status 401")
            || lower.contains("status 403")
            || lower.contains("status 404")
            || lower.contains("status 422")
            || lower.contains("bad request")
            || lower.contains("invalid argument")
            || lower.contains("unauthorized")
            || lower.contains("forbidden");
        matches_known_client_rejection && !Self::is_chained_timeout_message(&lower)
    }

    /// Classifica exaustivamente um `SessionExecutionError` conforme o estágio operacional.
    pub fn classify_session_execution_error(
        stage: OodExecutionStage,
        err: &SessionExecutionError,
    ) -> OodContainmentVerdict {
        match (stage, err) {
            (OodExecutionStage::CreateSession, SessionExecutionError::DispatchFailed(msg)) => {
                if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else if Self::is_known_deterministic_pre_dispatch_rejection(msg) {
                    Self::evaluate(OodFaultClass::DeterministicPreDispatchRejection, msg)
                } else {
                    Self::evaluate(OodFaultClass::UnknownExecutorFault, msg)
                }
            }
            (
                OodExecutionStage::CreateSession,
                SessionExecutionError::AmbiguousDispatchFailed(msg),
            ) => {
                let mut verdict = if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else {
                    Self::evaluate(OodFaultClass::AmbiguousOrPostDispatchExecutorFault, msg)
                };
                verdict.reason_code = "dispatch_ambiguous";
                verdict
            }
            (OodExecutionStage::CreateSession, SessionExecutionError::PostDispatchFailed(msg)) => {
                let mut verdict = if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else {
                    Self::evaluate(OodFaultClass::AmbiguousOrPostDispatchExecutorFault, msg)
                };
                verdict.reason_code = "post_dispatch_failed";
                verdict
            }
            (
                OodExecutionStage::WaitForCompletion | OodExecutionStage::ReconcilePoll,
                SessionExecutionError::DispatchFailed(msg),
            ) => {
                if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else {
                    Self::evaluate(OodFaultClass::UnknownExecutorFault, msg)
                }
            }
            (
                OodExecutionStage::WaitForCompletion | OodExecutionStage::ReconcilePoll,
                SessionExecutionError::AmbiguousDispatchFailed(msg)
                | SessionExecutionError::PostDispatchFailed(msg),
            ) => {
                let mut verdict = if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else {
                    Self::evaluate(OodFaultClass::AmbiguousOrPostDispatchExecutorFault, msg)
                };
                verdict.reason_code = "post_dispatch_failed";
                verdict
            }
            (
                OodExecutionStage::PreDispatchSidecar | OodExecutionStage::PostExecution,
                SessionExecutionError::DispatchFailed(msg)
                | SessionExecutionError::AmbiguousDispatchFailed(msg)
                | SessionExecutionError::PostDispatchFailed(msg),
            ) => {
                if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, msg)
                } else {
                    Self::evaluate(OodFaultClass::UnknownExecutorFault, msg)
                }
            }
        }
    }

    /// Classifica expiração de timeout durante polling de reconciliação diretamente em quarentena.
    pub fn classify_poll_timeout(session_name: &str, timeout: Duration) -> OodContainmentVerdict {
        Self::evaluate(
            OodFaultClass::ChainedTimeout,
            &format!(
                "reconcile poll_session timed out after {}ms for remote session '{session_name}'",
                timeout.as_millis()
            ),
        )
    }

    /// Classifica falhas de persistência ou transição no journal SQLite diretamente em quarentena.
    pub fn classify_journal_error(context: &str, detail: &str) -> OodContainmentVerdict {
        Self::evaluate(OodFaultClass::JournalFault, &format!("{context}: {detail}"))
    }

    /// Classifica rejeições do sidecar de segurança em `SidecarFault` (indisponibilidade/timeout)
    /// ou `DeterministicPreDispatchRejection` (veto determinístico de política/autoridade).
    pub fn classify_sidecar_rejection(rejection: &ContainmentRejection) -> OodContainmentVerdict {
        let detail = format!("pre-dispatch gate rejected: {rejection}");
        match rejection {
            ContainmentRejection::SafetyPlaneUnavailable(msg) => {
                if Self::is_chained_timeout_message(msg) {
                    Self::evaluate(OodFaultClass::ChainedTimeout, &detail)
                } else {
                    Self::evaluate(OodFaultClass::SidecarFault, &detail)
                }
            }
            ContainmentRejection::MissingSafetyClearance
            | ContainmentRejection::ExpiredSafetyClearance { .. }
            | ContainmentRejection::SafetyClearanceMismatch { .. }
            | ContainmentRejection::ModelWeightsHashMismatch { .. }
            | ContainmentRejection::MissingPinnedModelWeightsHash => {
                Self::evaluate(OodFaultClass::SidecarFault, &detail)
            }
            _ => Self::evaluate(OodFaultClass::DeterministicPreDispatchRejection, &detail),
        }
    }

    /// Classifica falhas pós-execução em rollback determinístico ou quarentena OOD imediata.
    pub fn classify_post_execution_fault(
        detail: &str,
        is_known_deterministic: bool,
    ) -> OodContainmentVerdict {
        if Self::is_chained_timeout_message(detail) {
            Self::evaluate(OodFaultClass::ChainedTimeout, detail)
        } else if is_known_deterministic {
            Self::evaluate(OodFaultClass::DeterministicPostExecutionRejection, detail)
        } else {
            Self::evaluate(OodFaultClass::UnknownExecutorFault, detail)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_timeout_faults_default_to_quarantine() {
        let unknown = OodFaultContainmentPolicy::classify_session_execution_error(
            OodExecutionStage::CreateSession,
            &SessionExecutionError::DispatchFailed("novel remote panic".into()),
        );
        assert_eq!(unknown.fault_class, OodFaultClass::UnknownExecutorFault);
        assert_eq!(unknown.action, OodContainmentAction::Quarantine);

        let timeout = OodFaultContainmentPolicy::classify_session_execution_error(
            OodExecutionStage::CreateSession,
            &SessionExecutionError::DispatchFailed("HTTP 400 after gateway timeout".into()),
        );
        assert_eq!(timeout.fault_class, OodFaultClass::ChainedTimeout);
        assert_eq!(timeout.action, OodContainmentAction::Quarantine);

        let known = OodFaultContainmentPolicy::classify_session_execution_error(
            OodExecutionStage::CreateSession,
            &SessionExecutionError::DispatchFailed("HTTP 422 invalid argument".into()),
        );
        assert_eq!(
            known.fault_class,
            OodFaultClass::DeterministicPreDispatchRejection
        );
        assert_eq!(known.action, OodContainmentAction::RollbackToFailed);
    }
}
