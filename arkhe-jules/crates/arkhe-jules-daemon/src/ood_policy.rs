use crate::service::SessionExecutionError;
use arkhe_jules_kernel::ContainmentRejection;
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
        panic!("contrato de domínio: implementação movida no commit seguinte")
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
        panic!("contrato de domínio: implementação movida no commit seguinte")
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
    pub fn evaluate(_fault_class: OodFaultClass, _detail: &str) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Detecta assinaturas de timeout encadeado ou expiração de prazo em mensagens de erro.
    pub fn is_chained_timeout_message(_msg: &str) -> bool {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Classifica exaustivamente um `SessionExecutionError` conforme o estágio operacional.
    pub fn classify_session_execution_error(
        _stage: OodExecutionStage,
        _err: &SessionExecutionError,
    ) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Classifica expiração de timeout durante polling de reconciliação diretamente em quarentena.
    pub fn classify_poll_timeout(_session_name: &str, _timeout: Duration) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Classifica falhas de persistência ou transição no journal SQLite diretamente em quarentena.
    pub fn classify_journal_error(_context: &str, _detail: &str) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Classifica rejeições do sidecar de segurança em `SidecarFault` (indisponibilidade/timeout)
    /// ou `DeterministicPreDispatchRejection` (veto determinístico de política/autoridade).
    pub fn classify_sidecar_rejection(_rejection: &ContainmentRejection) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Classifica falhas pós-execução em rollback determinístico ou quarentena OOD imediata.
    pub fn classify_post_execution_fault(
        _detail: &str,
        _is_known_deterministic: bool,
    ) -> OodContainmentVerdict {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }
}
