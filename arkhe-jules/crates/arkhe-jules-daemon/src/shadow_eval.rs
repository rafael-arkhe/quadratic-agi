//! Contratos de avaliação sombra pré-execução (`ShadowEvaluator` e `ShadowBackend`).
//!
//! Define traits e tipos canônicos de entrada/saída para simulação sombra antes de
//! `SessionExecutor::create_session`, com falha fechada (`FAIL_CLOSED`) em divergência
//! ou indisponibilidade do backend.

use arkhe_jules_core::ContentHash;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Código de erro canônico quando a avaliação sombra detecta divergência de efeito.
pub const SHADOW_EVAL_DIVERGENCE_CODE: &str = "shadow_eval_divergence";

/// Código de erro canônico quando o backend sombra falha ou excede timeout (fail-closed).
pub const SHADOW_EVAL_BACKEND_ERROR_CODE: &str = "shadow_eval_backend_error";

/// Erros fail-closed emitidos pela camada de avaliação sombra.
#[derive(Debug, Error)]
pub enum ShadowEvalError {
    #[error("FAIL_CLOSED: backend sombra falhou: {0}")]
    BackendFailed(String),

    #[error("FAIL_CLOSED: timeout na avaliação sombra após {timeout_ms}ms: {detail}")]
    Timeout { timeout_ms: u64, detail: String },

    #[error("FAIL_CLOSED: erro de serialização na avaliação sombra: {0}")]
    Serialization(String),

    #[error("FAIL_CLOSED: snapshot de efeito sombra inválido: {0}")]
    InvalidSnapshot(String),
}

/// Resumo determinístico de efeitos esperados ou simulados de uma operação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEffectSnapshot {
    pub action: String,
    pub digest: String,
    pub modified_targets: Vec<String>,
    pub safety_invariants_ok: bool,
    pub violated_invariants: Vec<String>,
    pub metadata: BTreeMap<String, String>,
}

/// Requisição de avaliação sombra pré-execução para uma sessão autorizada pelo `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowActionRequest {
    pub operation_id: ContentHash,
    pub repo: String,
    pub branch: String,
    pub parameters_digest: ContentHash,
    pub framed_prompt: String,
    pub expected_effect: ShadowEffectSnapshot,
}

/// Motivo estruturado de divergência entre efeito esperado e efeito simulado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowDivergenceReason {
    pub code: String,
    pub detail: String,
    pub expected_digest: String,
    pub simulated_digest: String,
    pub unexpected_targets: Vec<String>,
    pub violated_invariants: Vec<String>,
}

/// Veredito da avaliação sombra pré-execução (`Converged` ou `Diverged`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum ShadowVerdict {
    Converged {
        shadow_eval_digest: String,
        expected_digest: String,
        simulated_digest: String,
        backend_name: String,
    },
    Diverged {
        shadow_eval_digest: String,
        backend_name: String,
        reason: ShadowDivergenceReason,
    },
}

impl ShadowVerdict {
    /// Retorna `true` apenas quando o efeito simulado convergiu integralmente com o esperado.
    pub fn is_converged(&self) -> bool {
        matches!(self, Self::Converged { .. })
    }

    /// Retorna o digest de verificação sombra para registro em metadados/recibos off-chain.
    pub fn shadow_eval_digest(&self) -> &str {
        match self {
            Self::Converged {
                shadow_eval_digest, ..
            }
            | Self::Diverged {
                shadow_eval_digest, ..
            } => shadow_eval_digest,
        }
    }

    /// Retorna o motivo estruturado quando o veredito é `Diverged`.
    pub fn divergence_reason(&self) -> Option<&ShadowDivergenceReason> {
        match self {
            Self::Converged { .. } => None,
            Self::Diverged { reason, .. } => Some(reason),
        }
    }
}

/// Backend plugável que executa a simulação sombra isolada (in-process ou KVM air-gapped).
#[async_trait]
pub trait ShadowBackend: Send + Sync {
    fn name(&self) -> &str;

    async fn simulate(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError>;
}

/// Avaliador sombra pré-execução que combina simulação no backend e detector determinístico.
#[async_trait]
pub trait ShadowEvaluator: Send + Sync {
    async fn evaluate(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowVerdict, ShadowEvalError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct StubBackend;

    #[async_trait]
    impl ShadowBackend for StubBackend {
        fn name(&self) -> &str {
            "stub-backend"
        }

        async fn simulate(
            &self,
            request: &ShadowActionRequest,
        ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
            Ok(request.expected_effect.clone())
        }
    }

    struct StubEvaluator;

    #[async_trait]
    impl ShadowEvaluator for StubEvaluator {
        async fn evaluate(
            &self,
            request: &ShadowActionRequest,
        ) -> Result<ShadowVerdict, ShadowEvalError> {
            Ok(ShadowVerdict::Converged {
                shadow_eval_digest: "a".repeat(64),
                expected_digest: request.expected_effect.digest.clone(),
                simulated_digest: request.expected_effect.digest.clone(),
                backend_name: "stub-backend".into(),
            })
        }
    }

    #[tokio::test]
    async fn shadow_eval_interface_contracts_are_object_safe_and_serializable() {
        let backend: Arc<dyn ShadowBackend> = Arc::new(StubBackend);
        let evaluator: Arc<dyn ShadowEvaluator> = Arc::new(StubEvaluator);

        let expected = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: "b".repeat(64),
            modified_targets: vec!["repo:rafael-arkhe/quadratic-agi@main".into()],
            safety_invariants_ok: true,
            violated_invariants: vec![],
            metadata: BTreeMap::new(),
        };
        let req = ShadowActionRequest {
            operation_id: ContentHash::hash(b"op-contract-test"),
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest: ContentHash::hash(b"params-contract-test"),
            framed_prompt: "prompt seguro".into(),
            expected_effect: expected.clone(),
        };

        let simulated = backend.simulate(&req).await.expect("stub simulate");
        assert_eq!(simulated, expected);

        let verdict = evaluator.evaluate(&req).await.expect("stub evaluate");
        assert!(verdict.is_converged());
        assert_eq!(verdict.shadow_eval_digest(), "a".repeat(64));
        assert!(verdict.divergence_reason().is_none());

        let json = serde_json::to_string(&verdict).expect("serialize verdict");
        let parsed: ShadowVerdict = serde_json::from_str(&json).expect("deserialize verdict");
        assert_eq!(parsed, verdict);
    }
}
