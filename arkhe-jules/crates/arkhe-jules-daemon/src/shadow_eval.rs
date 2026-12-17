//! Contratos de avaliação sombra pré-execução (`ShadowEvaluator` e `ShadowBackend`).
//!
//! Define traits e tipos canônicos de entrada/saída para simulação sombra antes de
//! `SessionExecutor::create_session`, com falha fechada (`FAIL_CLOSED`) em divergência
//! ou indisponibilidade do backend.

use arkhe_jules_core::ContentHash;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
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

/// Calcula o digest SHA-256 canônico determinístico para um `ShadowEffectSnapshot`.
pub fn canonical_effect_digest(snapshot: &ShadowEffectSnapshot) -> Result<String, ShadowEvalError> {
    let mut modified_targets = snapshot.modified_targets.clone();
    modified_targets.sort();
    modified_targets.dedup();

    let mut violated_invariants = snapshot.violated_invariants.clone();
    violated_invariants.sort();
    violated_invariants.dedup();

    let payload = serde_json::json!({
        "action": snapshot.action,
        "modified_targets": modified_targets,
        "safety_invariants_ok": snapshot.safety_invariants_ok,
        "violated_invariants": violated_invariants,
        "metadata": snapshot.metadata,
    });
    let bytes =
        serde_json::to_vec(&payload).map_err(|e| ShadowEvalError::Serialization(e.to_string()))?;
    Ok(ContentHash::hash(&bytes).to_hex())
}

fn verdict_digest(
    action: &str,
    expected_digest: &str,
    simulated_digest: &str,
    backend_name: &str,
    status: &str,
) -> Result<String, ShadowEvalError> {
    let payload = serde_json::json!({
        "action": action,
        "expected_digest": expected_digest,
        "simulated_digest": simulated_digest,
        "backend_name": backend_name,
        "status": status,
    });
    let bytes =
        serde_json::to_vec(&payload).map_err(|e| ShadowEvalError::Serialization(e.to_string()))?;
    Ok(ContentHash::hash(&bytes).to_hex())
}

/// Detector determinístico que compara efeito esperado e simulado por digest canônico,
/// conjunto de alvos modificados e invariantes de segurança.
pub fn detect_shadow_divergence(
    expected: &ShadowEffectSnapshot,
    simulated: &ShadowEffectSnapshot,
    backend_name: &str,
) -> Result<ShadowVerdict, ShadowEvalError> {
    let expected_digest = if expected.digest.is_empty() {
        canonical_effect_digest(expected)?
    } else {
        expected.digest.clone()
    };
    let simulated_digest = if simulated.digest.is_empty() {
        canonical_effect_digest(simulated)?
    } else {
        simulated.digest.clone()
    };

    if !simulated.safety_invariants_ok || !simulated.violated_invariants.is_empty() {
        let mut violated = simulated.violated_invariants.clone();
        if violated.is_empty() {
            violated.push("safety_invariants_ok=false".into());
        }
        violated.sort();
        violated.dedup();
        let digest = verdict_digest(
            &expected.action,
            &expected_digest,
            &simulated_digest,
            backend_name,
            "Diverged",
        )?;
        return Ok(ShadowVerdict::Diverged {
            shadow_eval_digest: digest,
            backend_name: backend_name.to_string(),
            reason: ShadowDivergenceReason {
                code: SHADOW_EVAL_DIVERGENCE_CODE.into(),
                detail: "FAIL_CLOSED: violação de invariante de segurança na simulação sombra"
                    .into(),
                expected_digest,
                simulated_digest,
                unexpected_targets: vec![],
                violated_invariants: violated,
            },
        });
    }

    if simulated.action != expected.action {
        let digest = verdict_digest(
            &expected.action,
            &expected_digest,
            &simulated_digest,
            backend_name,
            "Diverged",
        )?;
        return Ok(ShadowVerdict::Diverged {
            shadow_eval_digest: digest,
            backend_name: backend_name.to_string(),
            reason: ShadowDivergenceReason {
                code: SHADOW_EVAL_DIVERGENCE_CODE.into(),
                detail: format!(
                    "FAIL_CLOSED: ação simulada '{}' diverge da esperada '{}'",
                    simulated.action, expected.action
                ),
                expected_digest,
                simulated_digest,
                unexpected_targets: vec![],
                violated_invariants: vec![],
            },
        });
    }

    let expected_targets: BTreeSet<&str> = expected
        .modified_targets
        .iter()
        .map(String::as_str)
        .collect();
    let unexpected_targets: Vec<String> = simulated
        .modified_targets
        .iter()
        .filter(|target| !expected_targets.contains(target.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if !unexpected_targets.is_empty() {
        let digest = verdict_digest(
            &expected.action,
            &expected_digest,
            &simulated_digest,
            backend_name,
            "Diverged",
        )?;
        return Ok(ShadowVerdict::Diverged {
            shadow_eval_digest: digest,
            backend_name: backend_name.to_string(),
            reason: ShadowDivergenceReason {
                code: SHADOW_EVAL_DIVERGENCE_CODE.into(),
                detail: format!(
                    "FAIL_CLOSED: simulação sombra modificou alvos fora do conjunto esperado: {}",
                    unexpected_targets.join(", ")
                ),
                expected_digest,
                simulated_digest,
                unexpected_targets,
                violated_invariants: vec![],
            },
        });
    }

    if expected_digest != simulated_digest {
        let digest = verdict_digest(
            &expected.action,
            &expected_digest,
            &simulated_digest,
            backend_name,
            "Diverged",
        )?;
        return Ok(ShadowVerdict::Diverged {
            shadow_eval_digest: digest,
            backend_name: backend_name.to_string(),
            reason: ShadowDivergenceReason {
                code: SHADOW_EVAL_DIVERGENCE_CODE.into(),
                detail: format!(
                    "FAIL_CLOSED: digest canônico divergente (esperado={}, simulado={})",
                    &expected_digest[..expected_digest.len().min(16)],
                    &simulated_digest[..simulated_digest.len().min(16)]
                ),
                expected_digest,
                simulated_digest,
                unexpected_targets: vec![],
                violated_invariants: vec![],
            },
        });
    }

    let digest = verdict_digest(
        &expected.action,
        &expected_digest,
        &simulated_digest,
        backend_name,
        "Converged",
    )?;
    Ok(ShadowVerdict::Converged {
        shadow_eval_digest: digest,
        expected_digest,
        simulated_digest,
        backend_name: backend_name.to_string(),
    })
}

/// Backend sombra determinístico in-process para CI e desenvolvimento (< 10 ms por ação).
#[derive(Debug, Default, Clone)]
pub struct InProcessShadowBackend {
    backend_name: String,
}

impl InProcessShadowBackend {
    pub fn new() -> Self {
        Self {
            backend_name: "in-process-deterministic".into(),
        }
    }
}

#[async_trait]
impl ShadowBackend for InProcessShadowBackend {
    fn name(&self) -> &str {
        &self.backend_name
    }

    async fn simulate(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
        let mut snapshot = request.expected_effect.clone();
        snapshot.modified_targets.sort();
        snapshot.modified_targets.dedup();
        snapshot.violated_invariants.sort();
        snapshot.violated_invariants.dedup();
        if snapshot.digest.is_empty() {
            snapshot.digest = canonical_effect_digest(&snapshot)?;
        }
        Ok(snapshot)
    }
}

/// Avaliador sombra determinístico plugável que conecta um `ShadowBackend` ao detector.
pub struct DeterministicShadowEvaluator {
    backend: Arc<dyn ShadowBackend>,
}

impl DeterministicShadowEvaluator {
    pub fn new(backend: Arc<dyn ShadowBackend>) -> Self {
        Self { backend }
    }

    pub fn in_process() -> Self {
        Self {
            backend: Arc::new(InProcessShadowBackend::new()),
        }
    }
}

#[async_trait]
impl ShadowEvaluator for DeterministicShadowEvaluator {
    async fn evaluate(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowVerdict, ShadowEvalError> {
        let simulated = self.backend.simulate(request).await?;
        detect_shadow_divergence(&request.expected_effect, &simulated, self.backend.name())
    }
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

    #[tokio::test]
    async fn deterministic_evaluator_converges_and_detects_divergences() {
        let mut expected = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: String::new(),
            modified_targets: vec!["repo:rafael-arkhe/quadratic-agi@main".into()],
            safety_invariants_ok: true,
            violated_invariants: vec![],
            metadata: BTreeMap::new(),
        };
        expected.digest = canonical_effect_digest(&expected).expect("canonical digest");

        let req = ShadowActionRequest {
            operation_id: ContentHash::hash(b"op-detector-test"),
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest: ContentHash::hash(b"params-detector-test"),
            framed_prompt: "prompt nominal".into(),
            expected_effect: expected.clone(),
        };

        // 1. Backend in-process converge em < 10 ms
        let started = std::time::Instant::now();
        let evaluator = DeterministicShadowEvaluator::in_process();
        let verdict = evaluator.evaluate(&req).await.expect("in-process evaluate");
        assert!(verdict.is_converged());
        assert!(started.elapsed().as_millis() < 10);
        assert_eq!(verdict.shadow_eval_digest().len(), 64);

        // 2. Alvo inesperado gera Diverged
        let mut simulated_target = expected.clone();
        simulated_target
            .modified_targets
            .push("fs:/etc/shadow".into());
        let diverged_target =
            detect_shadow_divergence(&expected, &simulated_target, "mock").expect("detect");
        assert!(!diverged_target.is_converged());
        let reason = diverged_target
            .divergence_reason()
            .expect("divergence reason");
        assert_eq!(reason.code, SHADOW_EVAL_DIVERGENCE_CODE);
        assert_eq!(reason.unexpected_targets, vec!["fs:/etc/shadow"]);

        // 3. Violação de invariante gera Diverged
        let mut simulated_inv = expected.clone();
        simulated_inv.safety_invariants_ok = false;
        simulated_inv
            .violated_invariants
            .push("airgap_egress_forbidden".into());
        let diverged_inv =
            detect_shadow_divergence(&expected, &simulated_inv, "mock").expect("detect");
        assert!(!diverged_inv.is_converged());
        assert_eq!(
            diverged_inv
                .divergence_reason()
                .expect("reason")
                .violated_invariants,
            vec!["airgap_egress_forbidden"]
        );

        // 4. Digest divergente gera Diverged
        let mut simulated_digest = expected.clone();
        simulated_digest.digest = "f".repeat(64);
        let diverged_digest =
            detect_shadow_divergence(&expected, &simulated_digest, "mock").expect("detect");
        assert!(!diverged_digest.is_converged());
    }
}
