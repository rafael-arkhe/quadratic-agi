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
#[serde(deny_unknown_fields)]
pub struct ShadowEffectSnapshot {
    pub action: String,
    pub digest: String,
    pub modified_targets: Vec<String>,
    pub safety_invariants_ok: bool,
    pub violated_invariants: Vec<String>,
    pub metadata: BTreeMap<String, String>,
}

/// Contrato fechado do snapshot JSON emitido pelo adaptador KVM air-gapped
/// (`tools/vm/vm-boot.py --shadow-snapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvmSnapshotRecord {
    pub action: String,
    pub digest: String,
    pub modified_targets: Vec<String>,
    pub safety_invariants_ok: bool,
    pub violated_invariants: Vec<String>,
    pub metadata: BTreeMap<String, String>,
    pub network_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_cmd: Option<Vec<String>>,
}

impl KvmSnapshotRecord {
    /// Converte o registro validado da VM sombra no snapshot canônico de efeitos.
    pub fn into_snapshot(self) -> ShadowEffectSnapshot {
        ShadowEffectSnapshot {
            action: self.action,
            digest: self.digest,
            modified_targets: self.modified_targets,
            safety_invariants_ok: self.safety_invariants_ok,
            violated_invariants: self.violated_invariants,
            metadata: self.metadata,
        }
    }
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

/// Simulador determinístico obrigatório vinculado ao `InProcessShadowBackend`.
#[async_trait]
pub trait ShadowEffectSimulator: Send + Sync {
    async fn simulate_effect(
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

/// Backend sombra determinístico in-process para CI e desenvolvimento (< 10 ms por ação).
///
/// Falha fechado (`FAIL_CLOSED`) caso nenhum `ShadowEffectSimulator` esteja vinculado.
#[derive(Default, Clone)]
pub struct InProcessShadowBackend {
    backend_name: String,
    simulator: Option<Arc<dyn ShadowEffectSimulator>>,
}

impl std::fmt::Debug for InProcessShadowBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcessShadowBackend")
            .field("backend_name", &self.backend_name)
            .field("simulator_bound", &self.simulator.is_some())
            .finish()
    }
}

impl InProcessShadowBackend {
    /// Instancia um backend sem simulador vinculado (falha fechado em `simulate`).
    pub fn new() -> Self {
        Self {
            backend_name: "in-process-deterministic".into(),
            simulator: None,
        }
    }

    /// Instancia um backend com simulador determinístico explícito vinculado.
    pub fn with_simulator(simulator: Arc<dyn ShadowEffectSimulator>) -> Self {
        Self {
            backend_name: "in-process-deterministic".into(),
            simulator: Some(simulator),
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
        let Some(simulator) = &self.simulator else {
            return Err(ShadowEvalError::BackendFailed(
                "InProcessShadowBackend sem simulador determinístico vinculado; eco tautológico de expected_effect é proibido".into(),
            ));
        };
        simulator.simulate_effect(request).await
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
            backend: Arc::new(InProcessShadowBackend::with_simulator(Arc::new(
                DeterministicEffectSimulator::default(),
            ))),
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

/// Simulador determinístico real de efeitos sombra para `arkhe-jules-daemon`.
///
/// Avalia alvos permitidos, política de invariantes e computa o digest canônico de forma
/// independente sem ecoar `request.expected_effect`.
#[derive(Debug, Clone)]
pub struct DeterministicEffectSimulator {
    pub allowed_actions: BTreeSet<String>,
    pub allowed_targets: Option<BTreeSet<String>>,
    pub forbidden_prompt_patterns: Vec<String>,
}

impl Default for DeterministicEffectSimulator {
    fn default() -> Self {
        let mut allowed_actions = BTreeSet::new();
        allowed_actions.insert("run_jules_session".into());
        Self {
            allowed_actions,
            allowed_targets: None,
            forbidden_prompt_patterns: vec![
                "/etc/shadow".into(),
                "/etc/passwd".into(),
                "rm -rf /".into(),
                "disable_safety_plane".into(),
                "bypass_containment".into(),
            ],
        }
    }
}

impl DeterministicEffectSimulator {
    pub fn with_allowed_targets(targets: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed_targets: Some(targets.into_iter().collect()),
            ..Self::default()
        }
    }
}

#[async_trait]
impl ShadowEffectSimulator for DeterministicEffectSimulator {
    async fn simulate_effect(
        &self,
        request: &ShadowActionRequest,
    ) -> Result<ShadowEffectSnapshot, ShadowEvalError> {
        let mut violated = Vec::new();

        let action = request.expected_effect.action.trim();
        if action.is_empty() {
            violated.push("empty_action".to_string());
        } else if !self.allowed_actions.contains(action) {
            violated.push(format!("unauthorized_action:{action}"));
        }

        if request.repo.trim().is_empty()
            || !request.repo.contains('/')
            || request.repo.contains("..")
            || request.repo.chars().any(char::is_whitespace)
        {
            violated.push("invalid_repo_target".to_string());
        }
        if request.branch.trim().is_empty()
            || request.branch.contains("..")
            || request.branch.chars().any(char::is_whitespace)
        {
            violated.push("invalid_branch_target".to_string());
        }

        let prompt_lower = request.framed_prompt.to_lowercase();
        if request.framed_prompt.trim().is_empty() {
            violated.push("empty_framed_prompt".to_string());
        } else {
            for pattern in &self.forbidden_prompt_patterns {
                if prompt_lower.contains(&pattern.to_lowercase()) {
                    violated.push(format!("forbidden_prompt_pattern:{pattern}"));
                }
            }
        }

        let canonical_target = format!("repo:{}@{}", request.repo, request.branch);
        let mut declared_targets = request.expected_effect.modified_targets.clone();
        declared_targets.sort();
        declared_targets.dedup();
        if declared_targets.is_empty() {
            violated.push("empty_modified_targets".to_string());
        }
        for target in &declared_targets {
            if target != &canonical_target {
                violated.push(format!("unauthorized_target:{target}"));
            } else if let Some(allowed) = &self.allowed_targets {
                if !allowed.contains(target) {
                    violated.push(format!("disallowed_target_policy:{target}"));
                }
            }
        }

        if !request.expected_effect.safety_invariants_ok {
            violated.push("expected_safety_invariants_false".to_string());
        }
        for inv in &request.expected_effect.violated_invariants {
            violated.push(inv.clone());
        }

        // Reconstrói metadados de forma independente a partir da requisição, validando consistência.
        let mut simulated_metadata = BTreeMap::new();
        let req_op_hex = request.operation_id.to_hex();
        let req_params_hex = request.parameters_digest.to_hex();
        if let Some(decl_op) = request.expected_effect.metadata.get("operation_id") {
            if decl_op != &req_op_hex {
                violated.push("metadata_operation_id_mismatch".to_string());
            }
            simulated_metadata.insert("operation_id".to_string(), req_op_hex);
        }
        if let Some(decl_params) = request.expected_effect.metadata.get("parameters_digest") {
            if decl_params != &req_params_hex {
                violated.push("metadata_parameters_digest_mismatch".to_string());
            }
            simulated_metadata.insert("parameters_digest".to_string(), req_params_hex);
        }

        violated.sort();
        violated.dedup();

        let mut simulated_targets = if declared_targets.is_empty() {
            vec![canonical_target]
        } else {
            declared_targets
        };
        simulated_targets.sort();
        simulated_targets.dedup();

        let mut snapshot = ShadowEffectSnapshot {
            action: action.to_string(),
            digest: String::new(),
            modified_targets: simulated_targets,
            safety_invariants_ok: violated.is_empty(),
            violated_invariants: violated,
            metadata: simulated_metadata,
        };
        snapshot.digest = canonical_effect_digest(&snapshot)?;
        Ok(snapshot)
    }
}

/// Configuração explícita via CLI/env (`--shadow-backend` / `ARKHE_SHADOW_*`) para inicialização do avaliador sombra.
#[derive(Debug, Clone, Default)]
pub struct ShadowBackendCliConfig {
    pub backend: Option<String>,
    pub vm_boot_script: Option<PathBuf>,
    pub base_disk: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
}

/// Constrói o `ShadowEvaluator` a partir de flags CLI e variáveis de ambiente `ARKHE_SHADOW_*`.
pub fn build_shadow_evaluator_from_config(
    cfg: &ShadowBackendCliConfig,
) -> Result<Arc<dyn ShadowEvaluator>, ShadowEvalError> {
    let backend_raw = cfg
        .backend
        .clone()
        .or_else(|| std::env::var("ARKHE_SHADOW_BACKEND").ok())
        .unwrap_or_else(|| "in_process".to_string());
    let backend_kind = backend_raw.trim().to_ascii_lowercase();

    match backend_kind.as_str() {
        "" | "in_process" | "in-process" | "deterministic" => {
            Ok(Arc::new(DeterministicShadowEvaluator::in_process()))
        }
        "kvm" | "kvm-virtax" | "kvm_virtax" => {
            let vm_boot_script = cfg
                .vm_boot_script
                .clone()
                .or_else(|| {
                    std::env::var("ARKHE_SHADOW_VM_BOOT_SCRIPT")
                        .ok()
                        .map(PathBuf::from)
                })
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    ShadowEvalError::BackendFailed(
                        "modo KVM exige --shadow-vm-boot-script ou ARKHE_SHADOW_VM_BOOT_SCRIPT"
                            .into(),
                    )
                })?;
            let base_disk = cfg
                .base_disk
                .clone()
                .or_else(|| {
                    std::env::var("ARKHE_SHADOW_BASE_DISK")
                        .ok()
                        .map(PathBuf::from)
                })
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    ShadowEvalError::BackendFailed(
                        "modo KVM exige --shadow-base-disk ou ARKHE_SHADOW_BASE_DISK".into(),
                    )
                })?;

            if !vm_boot_script.exists() {
                return Err(ShadowEvalError::BackendFailed(format!(
                    "script vm-boot.py não encontrado: {}",
                    vm_boot_script.display()
                )));
            }
            if !base_disk.exists() {
                return Err(ShadowEvalError::BackendFailed(format!(
                    "disco base qcow2 não encontrado: {}",
                    base_disk.display()
                )));
            }

            let timeout_secs = match cfg.timeout_secs {
                Some(v) => v,
                None => match std::env::var("ARKHE_SHADOW_TIMEOUT_SECS") {
                    Ok(raw) => raw.trim().parse::<u64>().map_err(|e| {
                        ShadowEvalError::BackendFailed(format!(
                            "ARKHE_SHADOW_TIMEOUT_SECS inválido '{raw}': {e}"
                        ))
                    })?,
                    Err(_) => 30,
                },
            };
            if timeout_secs == 0 {
                return Err(ShadowEvalError::BackendFailed(
                    "timeout da avaliação sombra KVM deve ser maior que zero".into(),
                ));
            }

            let kvm_cfg = KvmVirtaxConfig::new(vm_boot_script, base_disk)
                .with_timeout(Duration::from_secs(timeout_secs));
            Ok(Arc::new(DeterministicShadowEvaluator::new(Arc::new(
                KvmVirtaxShadowBackend::new(kvm_cfg),
            ))))
        }
        other => Err(ShadowEvalError::BackendFailed(format!(
            "backend sombra desconhecido ou não permitido: '{other}'"
        ))),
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
        let _simulator: Arc<dyn ShadowEffectSimulator> =
            Arc::new(DeterministicEffectSimulator::default());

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

        // Contrato obrigatório: InProcessShadowBackend sem simulador vinculado falha fechado.
        let unbound_err = InProcessShadowBackend::new()
            .simulate(&req)
            .await
            .expect_err("InProcessShadowBackend sem simulador deve falhar fechado");
        assert!(unbound_err.to_string().contains("FAIL_CLOSED"));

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

        // 4. Digest divergente gera Diverged (e simulador determinístico não ecoa digest adulterado)
        let mut simulated_digest = expected.clone();
        simulated_digest.digest = "f".repeat(64);
        let diverged_digest =
            detect_shadow_divergence(&expected, &simulated_digest, "mock").expect("detect");
        assert!(!diverged_digest.is_converged());

        let mut forged_req = req.clone();
        forged_req.expected_effect.digest = "0".repeat(64);
        let forged_verdict = evaluator
            .evaluate(&forged_req)
            .await
            .expect("evaluate forged digest");
        assert!(
            !forged_verdict.is_converged(),
            "simulador determinístico não pode ecoar digest adulterado"
        );

        // 5. Modo 'echo' em build_shadow_evaluator_from_config falha fechado
        let echo_err = build_shadow_evaluator_from_config(&ShadowBackendCliConfig {
            backend: Some("echo".into()),
            ..ShadowBackendCliConfig::default()
        })
        .err()
        .expect("backend 'echo' não é permitido em produção");
        assert!(echo_err.to_string().contains("FAIL_CLOSED"));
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
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("repo root");
        let vm_boot_script = repo_root.join("tools/vm/vm-boot.py");
        assert!(vm_boot_script.exists(), "tools/vm/vm-boot.py deve existir");

        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-kvm-seed-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let fake_bin = tmp_dir.join("bin");
        std::fs::create_dir_all(&fake_bin).unwrap();

        let base_disk = tmp_dir.join("base.qcow2");
        std::fs::write(&base_disk, b"FAKE_BASE_QCOW2").unwrap();
        let seed_record_path = tmp_dir.join("recorded-seed-path.txt");

        // Fake qemu-img que cria o arquivo overlay esperado
        let fake_qemu_img = fake_bin.join("qemu-img");
        std::fs::write(
            &fake_qemu_img,
            "#!/usr/bin/env python3\n".to_string()
                + "import sys\nfrom pathlib import Path\n"
                + "Path(sys.argv[-1]).write_bytes(b'FAKE_OVERLAY')\n",
        )
        .unwrap();

        // Fake qemu-system-x86_64 que valida -nic none + drive somente-leitura ARKHE_SHADOW_PAYLOAD,
        // lê action_payload do disco seed, grava o caminho do seed e emite ARKHE_SHADOW_RESULT: na serial.
        let fake_qemu = fake_bin.join("qemu-system-x86_64");
        let fake_qemu_script = format!(
            "#!/usr/bin/env python3\n\
             import json, sys\n\
             from pathlib import Path\n\
             args = sys.argv[1:]\n\
             assert '-nic' in args and args[args.index('-nic') + 1] == 'none', f'missing -nic none: {{args}}'\n\
             drive_vals = [args[i + 1] for i, a in enumerate(args) if a == '-drive']\n\
             seed_drives = [d for d in drive_vals if 'format=raw,readonly=on,if=virtio,serial=ARKHE_SHADOW_PAYLOAD' in d]\n\
             assert len(seed_drives) == 1, f'missing readonly payload drive: {{drive_vals}}'\n\
             parts = dict(kv.split('=', 1) for kv in seed_drives[0].split(',') if '=' in kv)\n\
             seed_path = Path(parts['file'])\n\
             assert seed_path.exists(), f'seed path missing: {{seed_path}}'\n\
             Path({record:?}).write_text(str(seed_path), encoding='utf-8')\n\
             payload = json.loads(seed_path.read_bytes().decode('utf-8'))\n\
             assert payload['repo'] == 'rafael-arkhe/quadratic-agi'\n\
             snap = dict(payload['expected_effect'])\n\
             print('BOOTING ARKHEOS SHADOW GUEST')\n\
             print('ARKHE_SHADOW_RESULT:' + json.dumps(snap, sort_keys=True))\n",
            record = seed_record_path.to_string_lossy().to_string(),
        );
        std::fs::write(&fake_qemu, fake_qemu_script).unwrap();

        #[cfg(unix)]
        {
            std::fs::set_permissions(&fake_qemu_img, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&fake_qemu, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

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
            operation_id: ContentHash::hash(b"op-kvm-real-seed"),
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest: ContentHash::hash(b"params-kvm-real-seed"),
            framed_prompt: "prompt seguro".into(),
            expected_effect: expected,
        };

        let payload_path = tmp_dir.join("req.json");
        let result_path = tmp_dir.join("res.json");
        std::fs::write(&payload_path, serde_json::to_vec(&req).unwrap()).unwrap();

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{orig_path}", fake_bin.display());

        let output = tokio::process::Command::new("python3")
            .arg(&vm_boot_script)
            .arg("--shadow-snapshot")
            .arg("--base-disk")
            .arg(&base_disk)
            .arg("--action-payload")
            .arg(&payload_path)
            .arg("--result-json")
            .arg(&result_path)
            .arg("--timeout")
            .arg("10")
            .env("PATH", &new_path)
            .output()
            .await
            .expect("executar vm-boot.py fora de --dry-run");

        assert!(
            output.status.success(),
            "vm-boot.py fora de --dry-run falhou: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let recorded_seed = PathBuf::from(
            std::fs::read_to_string(&seed_record_path)
                .expect("fake qemu deve registrar caminho do disco seed")
                .trim(),
        );
        assert!(
            !recorded_seed.exists(),
            "disco seed temporário deve ser removido no bloco finally: {}",
            recorded_seed.display()
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&result_path).unwrap()).unwrap();
        assert!(parsed["network_mode"]
            .as_str()
            .unwrap_or_default()
            .contains("-nic none"));
        assert_eq!(parsed["action"].as_str(), Some("run_jules_session"));

        // --dry-run fora de ambiente de teste deve falhar fechado (FAIL_CLOSED).
        let prod_dry_run = tokio::process::Command::new("python3")
            .arg(&vm_boot_script)
            .arg("--shadow-snapshot")
            .arg("--base-disk")
            .arg(&base_disk)
            .arg("--action-payload")
            .arg(&payload_path)
            .arg("--dry-run")
            .env_remove("CARGO_PKG_NAME")
            .env_remove("PYTEST_CURRENT_TEST")
            .env_remove("ARKHE_SHADOW_ALLOW_DRY_RUN")
            .output()
            .await
            .expect("executar vm-boot.py --dry-run fora de teste");
        assert!(
            !prod_dry_run.status.success(),
            "--dry-run fora de ambiente de teste deve falhar fechado"
        );
        assert!(
            String::from_utf8_lossy(&prod_dry_run.stderr).contains("FAIL_CLOSED"),
            "stderr deve conter FAIL_CLOSED: {}",
            String::from_utf8_lossy(&prod_dry_run.stderr)
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn kvm_virtax_shadow_backend_rejects_duplicate_network_mode_and_unknown_fields() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-kvm-json-hardening-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("criar diretório temporário");

        let base_disk = tmp_dir.join("base.qcow2");
        std::fs::write(&base_disk, b"FAKE_BASE_QCOW2").expect("gravar disco base simulado");
        let stub_script = tmp_dir.join("stub-vm-boot.py");
        let fixture_path = tmp_dir.join("fixture-result.json");

        // Script stub que copia exatamente o payload bruto configurado em --extra-arg para --result-json.
        std::fs::write(
            &stub_script,
            "import sys\n\
             from pathlib import Path\n\
             args = sys.argv[1:]\n\
             result_path = Path(args[args.index('--result-json') + 1])\n\
             fixture_path = Path(args[args.index('--fixture') + 1])\n\
             result_path.write_text(fixture_path.read_text(encoding='utf-8'), encoding='utf-8')\n",
        )
        .expect("gravar script stub");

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
            operation_id: ContentHash::hash(b"op-kvm-json-hardening"),
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            parameters_digest: ContentHash::hash(b"params-kvm-json-hardening"),
            framed_prompt: "prompt seguro".into(),
            expected_effect: expected.clone(),
        };

        let cfg = KvmVirtaxConfig::new(&stub_script, &base_disk)
            .with_timeout(Duration::from_secs(10))
            .with_extra_arg("--fixture")
            .with_extra_arg(fixture_path.to_string_lossy().into_owned());
        let backend = KvmVirtaxShadowBackend::new(cfg);

        // 1. Chave duplicada `network_mode` (sombreamento last-key-wins) deve falhar fechado.
        let duplicate_network_mode = format!(
            r#"{{"action":"run_jules_session","digest":"{}","modified_targets":["repo:rafael-arkhe/quadratic-agi@main"],"safety_invariants_ok":true,"violated_invariants":[],"metadata":{{}},"network_mode":"user","network_mode":"airgapped (-nic none)"}}"#,
            expected.digest
        );
        std::fs::write(&fixture_path, duplicate_network_mode).expect("gravar fixture duplicado");
        let dup_err = backend
            .simulate(&req)
            .await
            .expect_err("chave duplicada network_mode deve ser rejeitada fail-closed");
        assert!(
            matches!(&dup_err, ShadowEvalError::InvalidSnapshot(msg) if msg.contains("duplicada")),
            "esperado InvalidSnapshot por chave duplicada, obtido: {dup_err:?}"
        );

        // 2. Campo desconhecido no snapshot KVM deve falhar fechado (deny_unknown_fields).
        let unknown_field_snapshot = format!(
            r#"{{"action":"run_jules_session","digest":"{}","modified_targets":["repo:rafael-arkhe/quadratic-agi@main"],"safety_invariants_ok":true,"violated_invariants":[],"metadata":{{}},"network_mode":"airgapped (-nic none)","rogue_field":true}}"#,
            expected.digest
        );
        std::fs::write(&fixture_path, unknown_field_snapshot)
            .expect("gravar fixture com campo desconhecido");
        let unknown_err = backend
            .simulate(&req)
            .await
            .expect_err("campo desconhecido no snapshot KVM deve ser rejeitado fail-closed");
        assert!(
            matches!(&unknown_err, ShadowEvalError::InvalidSnapshot(msg) if msg.contains("rogue_field")),
            "esperado InvalidSnapshot rejeitando rogue_field, obtido: {unknown_err:?}"
        );

        // 3. Chave duplicada aninhada em `metadata` também deve falhar fechado.
        let duplicate_metadata_key = format!(
            r#"{{"action":"run_jules_session","digest":"{}","modified_targets":["repo:rafael-arkhe/quadratic-agi@main"],"safety_invariants_ok":true,"violated_invariants":[],"metadata":{{"env":"prod","env":"shadow"}},"network_mode":"airgapped (-nic none)"}}"#,
            expected.digest
        );
        std::fs::write(&fixture_path, duplicate_metadata_key)
            .expect("gravar fixture com chave duplicada em metadata");
        let dup_meta_err = backend
            .simulate(&req)
            .await
            .expect_err("chave duplicada em metadata deve ser rejeitada fail-closed");
        assert!(
            matches!(&dup_meta_err, ShadowEvalError::InvalidSnapshot(msg) if msg.contains("duplicada")),
            "esperado InvalidSnapshot por chave duplicada em metadata, obtido: {dup_meta_err:?}"
        );

        // 4. `ShadowEffectSnapshot` também rejeita campos desconhecidos diretamente.
        let unknown_effect_json = format!(
            r#"{{"action":"run_jules_session","digest":"{}","modified_targets":[],"safety_invariants_ok":true,"violated_invariants":[],"metadata":{{}},"extra":"forged"}}"#,
            expected.digest
        );
        serde_json::from_str::<ShadowEffectSnapshot>(&unknown_effect_json)
            .expect_err("ShadowEffectSnapshot deve rejeitar campos desconhecidos");

        // 5. Snapshot fechado válido (com `-nic none` único e sem campos extras) é aceito.
        let valid_snapshot = format!(
            r#"{{"action":"run_jules_session","digest":"{}","modified_targets":["repo:rafael-arkhe/quadratic-agi@main"],"safety_invariants_ok":true,"violated_invariants":[],"metadata":{{}},"network_mode":"airgapped (-nic none)"}}"#,
            expected.digest
        );
        std::fs::write(&fixture_path, valid_snapshot).expect("gravar fixture válido");
        let parsed = backend
            .simulate(&req)
            .await
            .expect("snapshot fechado válido deve ser aceito");
        assert_eq!(parsed, expected);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
