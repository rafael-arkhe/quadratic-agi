//! Contrato MCP `desktop.*` e política `DesktopSandboxPolicy` para automação desktop
//! confinada exclusivamente a um sandbox GUI efêmero (container Xvfb/Wayland sem acesso ao host).
//!
//! Toda mutação (`desktop.dispatch_action`) exige aprovação humana explícita vinculada ao
//! `operation_id` do `WorkIntent` e validada pelo `ContainmentGate` canônico.

use crate::containment::{ContainmentGate, ContainmentRejection, DispatchPermit, GateDecision};
use crate::evidence::SafetyClearance;
use crate::policy::{
    EvidenceKindRequirement, GatePhase, PolicyError, PolicyEvaluator, RequiredEvidence,
};
use arkhe_jules_core::{ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use thiserror::Error;

/// Nome canônico da ferramenta MCP de leitura da árvore de acessibilidade (somente leitura).
pub const MCP_TOOL_DESKTOP_SNAPSHOT_A11Y: &str = "desktop.snapshot_a11y";

/// Nome canônico da ferramenta MCP de despacho de ações mutáveis na GUI do sandbox.
pub const MCP_TOOL_DESKTOP_DISPATCH_ACTION: &str = "desktop.dispatch_action";

/// Caminho canônico do `Containerfile` de sandbox reutilizado sem runtime paralelo.
pub const CANONICAL_SANDBOX_CONTAINERFILE: &str = "packaging/sandbox/Containerfile";

/// Domínio criptográfico para derivar o hash determinístico da evidência de aprovação humana
/// vinculada ao `operation_id` de uma ação desktop.
pub const DESKTOP_APPROVAL_EVIDENCE_DOMAIN: &str = "ARKHE/JULES/DESKTOP_MCP_APPROVAL/v1";

/// Domínio criptográfico para derivar o `WorkIntent.target` vinculado ao sandbox GUI efêmero.
pub const DESKTOP_SANDBOX_TARGET_DOMAIN: &str = "ARKHE/JULES/DESKTOP_SANDBOX_TARGET/v1";

/// Versão do schema MCP `desktop.*`.
pub const DESKTOP_MCP_SCHEMA_VERSION_V1: u32 = 1;

fn default_schema_version() -> u32 {
    DESKTOP_MCP_SCHEMA_VERSION_V1
}

/// Backend gráfico isolado dentro do container efêmero (Xvfb ou Wayland).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopDisplayBackend {
    Xvfb,
    Wayland,
}

/// Especificação declarativa do container GUI efêmero reutilizando `packaging/sandbox/Containerfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopSandboxContainerSpec {
    /// Identificador único do container GUI efêmero (`^[a-z0-9][a-z0-9_-]{2,63}$`).
    pub sandbox_id: String,
    /// Caminho do `Containerfile` canônico (`packaging/sandbox/Containerfile`).
    pub containerfile_path: String,
    /// Backend gráfico interno do sandbox (`xvfb` ou `wayland`).
    pub display_backend: DesktopDisplayBackend,
    /// Endpoint de display confinado ao namespace do sandbox (ex.: `xvfb://sandbox-gui-1/:99`).
    pub display_endpoint: String,
    /// Container deve ser estritamente efêmero (`true`).
    pub ephemeral: bool,
    /// Acesso à rede do host deve ser desabilitado (`false`).
    pub host_network: bool,
    /// Compartilhamento de IPC com o host deve ser desabilitado (`false`).
    pub host_ipc: bool,
    /// Compartilhamento de PID com o host deve ser desabilitado (`false`).
    pub host_pid: bool,
    /// Montagem de socket/display X11/Wayland do host deve ser desabilitada (`false`).
    pub host_display_mounted: bool,
}

impl DesktopSandboxContainerSpec {
    /// Constrói uma especificação segura padrão para um sandbox GUI efêmero isolado.
    pub fn ephemeral_isolated(
        sandbox_id: impl Into<String>,
        display_backend: DesktopDisplayBackend,
    ) -> Result<Self, DesktopSandboxError> {
        let sandbox_id = sandbox_id.into();
        let display_endpoint = match display_backend {
            DesktopDisplayBackend::Xvfb => format!("xvfb://{sandbox_id}/:99"),
            DesktopDisplayBackend::Wayland => format!("wayland://{sandbox_id}/wayland-0"),
        };
        let spec = Self {
            sandbox_id,
            containerfile_path: CANONICAL_SANDBOX_CONTAINERFILE.to_string(),
            display_backend,
            display_endpoint,
            ephemeral: true,
            host_network: false,
            host_ipc: false,
            host_pid: false,
            host_display_mounted: false,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Valida fail-closed todas as invariantes de isolamento do container GUI efêmero.
    pub fn validate(&self) -> Result<(), DesktopSandboxError> {
        validate_sandbox_id(&self.sandbox_id)?;
        if self.containerfile_path != CANONICAL_SANDBOX_CONTAINERFILE {
            return Err(DesktopSandboxError::InvalidSandboxSpec(format!(
                "containerfile_path deve ser '{CANONICAL_SANDBOX_CONTAINERFILE}'"
            )));
        }
        if !self.ephemeral {
            return Err(DesktopSandboxError::InvalidSandboxSpec(
                "sandbox GUI deve ser efêmero (ephemeral=true)".into(),
            ));
        }
        if self.host_network || self.host_ipc || self.host_pid || self.host_display_mounted {
            return Err(DesktopSandboxError::HostEscapeAttempt {
                reason: "container GUI não pode compartilhar rede, IPC, PID ou display do host"
                    .into(),
            });
        }
        validate_sandbox_display_endpoint(
            &self.sandbox_id,
            self.display_backend,
            &self.display_endpoint,
        )?;
        Ok(())
    }
}

/// Descritor de schema de ferramenta MCP `desktop.*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopMcpToolSchema {
    pub name: String,
    pub description: String,
    pub mutates_state: bool,
    pub requires_human_approval: bool,
    pub input_schema: Value,
}

/// Retorna os schemas JSON estritos (`additionalProperties: false`) das ferramentas MCP
/// `desktop.snapshot_a11y` e `desktop.dispatch_action`.
pub fn desktop_mcp_tool_schemas() -> Vec<DesktopMcpToolSchema> {
    vec![
        DesktopMcpToolSchema {
            name: MCP_TOOL_DESKTOP_SNAPSHOT_A11Y.to_string(),
            description: "Captura a árvore de acessibilidade (somente leitura) dentro do sandbox GUI efêmero.".to_string(),
            mutates_state: false,
            requires_human_approval: false,
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["sandbox_id", "display_endpoint"],
                "properties": {
                    "schema_version": { "type": "integer", "const": DESKTOP_MCP_SCHEMA_VERSION_V1 },
                    "sandbox_id": { "type": "string", "minLength": 3, "maxLength": 64 },
                    "display_endpoint": { "type": "string", "minLength": 1 },
                    "root_node_id": { "type": ["string", "null"] },
                    "max_depth": { "type": ["integer", "null"], "minimum": 1, "maximum": 32 }
                }
            }),
        },
        DesktopMcpToolSchema {
            name: MCP_TOOL_DESKTOP_DISPATCH_ACTION.to_string(),
            description: "Despacha uma ação mutável de GUI exclusivamente dentro do sandbox efêmero após aprovação humana validada pelo ContainmentGate.".to_string(),
            mutates_state: true,
            requires_human_approval: true,
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["sandbox_id", "display_endpoint", "target_node_id", "action"],
                "properties": {
                    "schema_version": { "type": "integer", "const": DESKTOP_MCP_SCHEMA_VERSION_V1 },
                    "sandbox_id": { "type": "string", "minLength": 3, "maxLength": 64 },
                    "display_endpoint": { "type": "string", "minLength": 1 },
                    "target_node_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "action": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["kind"],
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": ["click", "type_text", "key_press", "scroll", "focus"]
                            },
                            "text": { "type": ["string", "null"] },
                            "key": { "type": ["string", "null"] },
                            "delta_y": { "type": ["integer", "null"] }
                        }
                    }
                }
            }),
        },
    ]
}

/// Requisição MCP para `desktop.snapshot_a11y`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopSnapshotA11yRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub sandbox_id: String,
    pub display_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u8>,
}

/// Nó individual da árvore de acessibilidade capturada no sandbox GUI efêmero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A11yNode {
    pub node_id: String,
    pub role: String,
    pub name: String,
    pub interactive: bool,
}

/// Resposta MCP para `desktop.snapshot_a11y`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopSnapshotA11yResponse {
    pub sandbox_id: String,
    pub display_endpoint: String,
    pub snapshot_hash: ContentHash,
    pub nodes: Vec<A11yNode>,
}

/// Tipo de ação mutável suportada por `desktop.dispatch_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopActionKind {
    Click,
    TypeText { text: String },
    KeyPress { key: String },
    Scroll { delta_y: i32 },
    Focus,
}

/// Requisição MCP para `desktop.dispatch_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopDispatchActionRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub sandbox_id: String,
    pub display_endpoint: String,
    pub target_node_id: String,
    pub action: DesktopActionKind,
}

impl DesktopDispatchActionRequest {
    /// Serializa a requisição em JSON canônico determinístico para vinculação ao `WorkIntent`.
    pub fn canonical_parameters(&self) -> Result<Vec<u8>, DesktopSandboxError> {
        serde_json::to_vec(self).map_err(|e| DesktopSandboxError::InvalidMcpPayload(e.to_string()))
    }
}

/// Resposta MCP para `desktop.dispatch_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopDispatchActionResponse {
    pub sandbox_id: String,
    pub operation_id: ContentHash,
    pub policy_digest: ContentHash,
    pub evidence_refs: Vec<ContentHash>,
    pub executed: bool,
    pub post_action_snapshot_hash: ContentHash,
}

/// Erros fail-closed da fronteira MCP do sandbox GUI efêmero.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum DesktopSandboxError {
    #[error("especificação de sandbox GUI inválida: {0}")]
    InvalidSandboxSpec(String),
    #[error("política de sandbox GUI inválida: {0}")]
    InvalidPolicy(String),
    #[error("tentativa de escape para o host bloqueada: {reason}")]
    HostEscapeAttempt { reason: String },
    #[error("sandbox_id divergente: esperado '{expected}', recebido '{found}'")]
    SandboxMismatch { expected: String, found: String },
    #[error("versão de schema MCP não suportada: esperada {expected}, recebida {found}")]
    UnsupportedSchemaVersion { expected: u32, found: u32 },
    #[error("ferramenta MCP desconhecida: '{tool}'")]
    UnknownMcpTool { tool: String },
    #[error("payload MCP inválido: {0}")]
    InvalidMcpPayload(String),
    #[error("WorkIntent não corresponde à requisição desktop.dispatch_action fornecida")]
    IntentRequestMismatch,
    #[error("ContainmentGate rejeitou a ação desktop: {0}")]
    ContainmentRejected(#[from] ContainmentRejection),
    #[error("falha no backend do sandbox GUI: {0}")]
    BackendFailure(String),
}

/// Calcula o hash canônico de `WorkIntent.target` vinculado ao `sandbox_id` efêmero.
pub fn desktop_sandbox_target_hash(sandbox_id: &str) -> ContentHash {
    ContentHash::domain(DESKTOP_SANDBOX_TARGET_DOMAIN, &[sandbox_id.as_bytes()])
}

/// Calcula o hash determinístico da evidência `Evidence::Approval` vinculada ao `operation_id`,
/// `parameters_digest` e `policy_digest` para ações `desktop.dispatch_action`.
pub fn desktop_approval_evidence_hash(
    operation_id: &ContentHash,
    parameters_digest: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        DESKTOP_APPROVAL_EVIDENCE_DOMAIN,
        &[
            operation_id.as_bytes(),
            parameters_digest.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

/// Política fail-closed vinculada ao `operation_id` do `ContainmentGate` para automação desktop
/// dentro de um único sandbox GUI efêmero.
#[derive(Debug, Clone)]
pub struct DesktopSandboxPolicy {
    policy_digest: ContentHash,
    container_spec: DesktopSandboxContainerSpec,
    min_human_approvers: usize,
}

impl DesktopSandboxPolicy {
    /// Constrói e valida uma `DesktopSandboxPolicy` fail-closed.
    ///
    /// Rejeita `policy_digest == ContentHash::ZERO`, `min_human_approvers == 0` ou qualquer
    /// especificação de container que permita escape para o host.
    pub fn try_new(
        policy_digest: ContentHash,
        container_spec: DesktopSandboxContainerSpec,
        min_human_approvers: usize,
    ) -> Result<Self, DesktopSandboxError> {
        if policy_digest == ContentHash::ZERO {
            return Err(DesktopSandboxError::InvalidPolicy(
                "policy_digest não pode ser zero".into(),
            ));
        }
        if min_human_approvers == 0 {
            return Err(DesktopSandboxError::InvalidPolicy(
                "min_human_approvers deve ser pelo menos 1".into(),
            ));
        }
        container_spec.validate()?;
        Ok(Self {
            policy_digest,
            container_spec,
            min_human_approvers,
        })
    }

    pub fn container_spec(&self) -> &DesktopSandboxContainerSpec {
        &self.container_spec
    }

    pub fn min_human_approvers(&self) -> usize {
        self.min_human_approvers
    }

    /// Calcula o hash esperado da evidência de aprovação humana para `intent`.
    pub fn approval_hash_for(&self, intent: &WorkIntent) -> ContentHash {
        desktop_approval_evidence_hash(
            &intent.operation_id(),
            &intent.parameters_digest(),
            &self.policy_digest,
        )
    }

    /// Constrói o `WorkIntent` canônico para uma requisição `desktop.dispatch_action`
    /// após validar que a requisição está confinada ao sandbox GUI efêmero.
    pub fn build_dispatch_intent(
        &self,
        requested_by: Did,
        request_identity: RequestIdentity,
        created_at: Timestamp,
        request: &DesktopDispatchActionRequest,
    ) -> Result<WorkIntent, DesktopSandboxError> {
        self.validate_dispatch_request(request)?;
        Ok(WorkIntent {
            requested_by,
            intent_type: WorkIntentType::RunJulesSession,
            target: desktop_sandbox_target_hash(&self.container_spec.sandbox_id),
            parameters: request.canonical_parameters()?,
            context: vec![],
            request_identity,
            created_at,
        })
    }

    /// Valida fail-closed uma requisição de leitura `desktop.snapshot_a11y`.
    pub fn validate_snapshot_request(
        &self,
        request: &DesktopSnapshotA11yRequest,
    ) -> Result<(), DesktopSandboxError> {
        validate_schema_version(request.schema_version)?;
        self.validate_sandbox_binding(&request.sandbox_id, &request.display_endpoint)?;
        if let Some(root_node_id) = &request.root_node_id {
            validate_a11y_node_id(root_node_id)?;
        }
        if let Some(depth) = request.max_depth {
            if depth == 0 || depth > 32 {
                return Err(DesktopSandboxError::InvalidMcpPayload(
                    "max_depth deve estar entre 1 e 32".into(),
                ));
            }
        }
        Ok(())
    }

    /// Valida fail-closed uma requisição mutável `desktop.dispatch_action`.
    pub fn validate_dispatch_request(
        &self,
        request: &DesktopDispatchActionRequest,
    ) -> Result<(), DesktopSandboxError> {
        validate_schema_version(request.schema_version)?;
        self.validate_sandbox_binding(&request.sandbox_id, &request.display_endpoint)?;
        validate_a11y_node_id(&request.target_node_id)?;
        match &request.action {
            DesktopActionKind::TypeText { text } => {
                if text.bytes().any(|b| b == 0) {
                    return Err(DesktopSandboxError::InvalidMcpPayload(
                        "text não pode conter byte NUL".into(),
                    ));
                }
            }
            DesktopActionKind::KeyPress { key } => {
                if key.trim().is_empty() || key.bytes().any(|b| b == 0) {
                    return Err(DesktopSandboxError::InvalidMcpPayload(
                        "key deve ser não vazia e sem byte NUL".into(),
                    ));
                }
            }
            DesktopActionKind::Click
            | DesktopActionKind::Scroll { .. }
            | DesktopActionKind::Focus => {}
        }
        Ok(())
    }

    fn validate_sandbox_binding(
        &self,
        sandbox_id: &str,
        display_endpoint: &str,
    ) -> Result<(), DesktopSandboxError> {
        self.container_spec.validate()?;
        validate_sandbox_id(sandbox_id)?;
        if contains_host_escape_markers(display_endpoint) {
            return Err(DesktopSandboxError::HostEscapeAttempt {
                reason: format!("display_endpoint fora do sandbox efêmero: '{display_endpoint}'"),
            });
        }
        if sandbox_id != self.container_spec.sandbox_id {
            return Err(DesktopSandboxError::SandboxMismatch {
                expected: self.container_spec.sandbox_id.clone(),
                found: sandbox_id.to_string(),
            });
        }
        validate_sandbox_display_endpoint(
            &self.container_spec.sandbox_id,
            self.container_spec.display_backend,
            display_endpoint,
        )?;
        if display_endpoint != self.container_spec.display_endpoint {
            return Err(DesktopSandboxError::HostEscapeAttempt {
                reason: format!(
                    "display_endpoint divergente do sandbox confinado: esperado '{}', recebido '{}'",
                    self.container_spec.display_endpoint, display_endpoint
                ),
            });
        }
        Ok(())
    }
}

impl PolicyEvaluator for DesktopSandboxPolicy {
    fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        if policy_digest != &self.policy_digest {
            return Err(PolicyError::DigestMismatch);
        }
        let expected_target = desktop_sandbox_target_hash(&self.container_spec.sandbox_id);
        if intent.target != expected_target {
            return Err(PolicyError::UnmappedIntent);
        }
        let approval_req = RequiredEvidence {
            evidence_kind: EvidenceKindRequirement::Approval {
                min_signers: self.min_human_approvers,
            },
            evidence_hash: Some(self.approval_hash_for(intent)),
        };
        match phase {
            GatePhase::PreDispatch => Ok(vec![approval_req]),
            GatePhase::PostExecution | GatePhase::Promotion => Ok(vec![approval_req]),
        }
    }
}

/// Contrato do backend de automação GUI que executa exclusivamente dentro do container efêmero.
pub trait DesktopSandboxBackend: Send + Sync {
    /// Captura a árvore de acessibilidade somente leitura do sandbox GUI efêmero.
    fn snapshot_a11y(
        &self,
        request: &DesktopSnapshotA11yRequest,
    ) -> Result<DesktopSnapshotA11yResponse, DesktopSandboxError>;

    /// Executa a ação mutável no sandbox GUI efêmero mediante `DispatchPermit` selado pelo
    /// `ContainmentGate`.
    fn dispatch_action(
        &self,
        request: &DesktopDispatchActionRequest,
        permit: &DispatchPermit,
    ) -> Result<ContentHash, DesktopSandboxError>;
}

/// Adapter MCP fail-closed que expõe `desktop.snapshot_a11y` e `desktop.dispatch_action`
/// exclusivamente sobre um container GUI efêmero, reutilizando `ContainmentGate` para exigir
/// aprovação humana explícita vinculada ao `operation_id` antes de qualquer mutação.
pub struct DesktopMcpAdapter<B: DesktopSandboxBackend> {
    gate: Arc<ContainmentGate>,
    policy: DesktopSandboxPolicy,
    backend: Arc<B>,
}

impl<B: DesktopSandboxBackend> DesktopMcpAdapter<B> {
    /// Constrói o adapter MCP validando fail-closed o isolamento do container efêmero e a
    /// correspondência exata do `policy_digest` com o `ContainmentGate`.
    pub fn try_new(
        gate: Arc<ContainmentGate>,
        policy: DesktopSandboxPolicy,
        backend: Arc<B>,
    ) -> Result<Self, DesktopSandboxError> {
        policy.container_spec().validate()?;
        if policy.policy_digest() != gate.policy_digest() {
            return Err(DesktopSandboxError::InvalidPolicy(
                "policy_digest de DesktopSandboxPolicy diverge do ContainmentGate".into(),
            ));
        }
        Ok(Self {
            gate,
            policy,
            backend,
        })
    }

    pub fn policy(&self) -> &DesktopSandboxPolicy {
        &self.policy
    }

    /// Lista os schemas MCP `desktop.*` suportados por este adapter.
    pub fn list_tools(&self) -> Vec<DesktopMcpToolSchema> {
        desktop_mcp_tool_schemas()
    }

    /// Executa `desktop.snapshot_a11y` (somente leitura) após validar a fronteira do sandbox GUI.
    pub fn snapshot_a11y(
        &self,
        request: &DesktopSnapshotA11yRequest,
    ) -> Result<DesktopSnapshotA11yResponse, DesktopSandboxError> {
        self.policy.validate_snapshot_request(request)?;
        self.backend.snapshot_a11y(request)
    }

    /// Executa `desktop.dispatch_action` de forma fail-closed:
    /// 1. Bloqueia qualquer alvo ou endpoint fora do sandbox GUI efêmero (escape de host).
    /// 2. Verifica correspondência exata entre `intent` e `request` (alvo + `parameters_digest`).
    /// 3. Submete o `intent` ao `ContainmentGate::authorize_dispatch` (exigindo `SafetyClearance`,
    ///    lease atômico no journal e `Evidence::Approval` humana vinculada ao `operation_id`).
    /// 4. Só invoca o backend do sandbox GUI mediante `GateDecision::Permit`.
    pub fn dispatch_action(
        &self,
        intent: &WorkIntent,
        request: &DesktopDispatchActionRequest,
    ) -> Result<DesktopDispatchActionResponse, DesktopSandboxError> {
        if self.gate.is_desktop_kill_switch_engaged() {
            return Err(DesktopSandboxError::ContainmentRejected(
                ContainmentRejection::DesktopKillSwitchEngaged,
            ));
        }
        self.validate_intent_and_request(intent, request)?;
        let decision = self.gate.authorize_dispatch(intent);
        self.finish_dispatch(request, decision)
    }

    /// Variante de `dispatch_action` utilizando `SafetyClearance` fornecido explicitamente.
    pub fn dispatch_action_with_clearance(
        &self,
        intent: &WorkIntent,
        clearance: &SafetyClearance,
        request: &DesktopDispatchActionRequest,
    ) -> Result<DesktopDispatchActionResponse, DesktopSandboxError> {
        if self.gate.is_desktop_kill_switch_engaged() {
            return Err(DesktopSandboxError::ContainmentRejected(
                ContainmentRejection::DesktopKillSwitchEngaged,
            ));
        }
        self.validate_intent_and_request(intent, request)?;
        let decision = self
            .gate
            .authorize_dispatch_with_clearance(intent, clearance);
        self.finish_dispatch(request, decision)
    }

    /// Roteia uma chamada MCP (`desktop.snapshot_a11y` ou `desktop.dispatch_action`) de forma
    /// fail-closed, rejeitando ferramentas desconhecidas ou payloads fora do schema estrito.
    pub fn handle_mcp_tool_call(
        &self,
        tool_name: &str,
        arguments: Value,
        intent: Option<&WorkIntent>,
    ) -> Result<Value, DesktopSandboxError> {
        match tool_name {
            MCP_TOOL_DESKTOP_SNAPSHOT_A11Y => {
                let request: DesktopSnapshotA11yRequest = serde_json::from_value(arguments)
                    .map_err(|e| DesktopSandboxError::InvalidMcpPayload(e.to_string()))?;
                let response = self.snapshot_a11y(&request)?;
                serde_json::to_value(response)
                    .map_err(|e| DesktopSandboxError::InvalidMcpPayload(e.to_string()))
            }
            MCP_TOOL_DESKTOP_DISPATCH_ACTION => {
                let intent = intent.ok_or(DesktopSandboxError::IntentRequestMismatch)?;
                let request: DesktopDispatchActionRequest = serde_json::from_value(arguments)
                    .map_err(|e| DesktopSandboxError::InvalidMcpPayload(e.to_string()))?;
                let response = self.dispatch_action(intent, &request)?;
                serde_json::to_value(response)
                    .map_err(|e| DesktopSandboxError::InvalidMcpPayload(e.to_string()))
            }
            other => Err(DesktopSandboxError::UnknownMcpTool {
                tool: other.to_string(),
            }),
        }
    }

    fn validate_intent_and_request(
        &self,
        intent: &WorkIntent,
        request: &DesktopDispatchActionRequest,
    ) -> Result<(), DesktopSandboxError> {
        self.policy.validate_dispatch_request(request)?;
        let expected_target = desktop_sandbox_target_hash(&self.policy.container_spec().sandbox_id);
        let expected_params_digest = ContentHash::hash(&request.canonical_parameters()?);
        if intent.target != expected_target || intent.parameters_digest() != expected_params_digest
        {
            return Err(DesktopSandboxError::IntentRequestMismatch);
        }
        Ok(())
    }

    fn finish_dispatch(
        &self,
        request: &DesktopDispatchActionRequest,
        decision: GateDecision,
    ) -> Result<DesktopDispatchActionResponse, DesktopSandboxError> {
        match decision {
            GateDecision::Permit(permit) => {
                let post_action_snapshot_hash = match self.backend.dispatch_action(request, &permit)
                {
                    Ok(hash) => hash,
                    Err(err) => {
                        let reason = format!("desktop mcp backend error: {err}");
                        self.gate
                            .abort_dispatch_permit(&permit, &reason)
                            .map_err(DesktopSandboxError::ContainmentRejected)?;
                        return Err(err);
                    }
                };
                Ok(DesktopDispatchActionResponse {
                    sandbox_id: request.sandbox_id.clone(),
                    operation_id: permit.operation_id(),
                    policy_digest: permit.policy_digest(),
                    evidence_refs: permit.evidence_refs().to_vec(),
                    executed: true,
                    post_action_snapshot_hash,
                })
            }
            GateDecision::Reject(rejection) => {
                Err(DesktopSandboxError::ContainmentRejected(rejection))
            }
            GateDecision::Allow { .. } => Err(DesktopSandboxError::ContainmentRejected(
                ContainmentRejection::InvalidDispatchPermit,
            )),
        }
    }
}

fn validate_schema_version(version: u32) -> Result<(), DesktopSandboxError> {
    if version != DESKTOP_MCP_SCHEMA_VERSION_V1 {
        return Err(DesktopSandboxError::UnsupportedSchemaVersion {
            expected: DESKTOP_MCP_SCHEMA_VERSION_V1,
            found: version,
        });
    }
    Ok(())
}

fn validate_sandbox_id(sandbox_id: &str) -> Result<(), DesktopSandboxError> {
    let bytes = sandbox_id.as_bytes();
    if bytes.len() < 3 || bytes.len() > 64 {
        return Err(DesktopSandboxError::InvalidSandboxSpec(
            "sandbox_id deve ter entre 3 e 64 caracteres".into(),
        ));
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(DesktopSandboxError::InvalidSandboxSpec(
            "sandbox_id deve iniciar com letra minúscula ASCII ou dígito".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!("sandbox_id contém caracteres proibidos: '{sandbox_id}'"),
        });
    }
    Ok(())
}

fn validate_sandbox_display_endpoint(
    sandbox_id: &str,
    backend: DesktopDisplayBackend,
    endpoint: &str,
) -> Result<(), DesktopSandboxError> {
    if endpoint.trim().is_empty() || contains_host_escape_markers(endpoint) {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!("display_endpoint fora do sandbox efêmero: '{endpoint}'"),
        });
    }
    let expected_prefix = match backend {
        DesktopDisplayBackend::Xvfb => format!("xvfb://{sandbox_id}/:"),
        DesktopDisplayBackend::Wayland => format!("wayland://{sandbox_id}/wayland-"),
    };
    let Some(suffix) = endpoint.strip_prefix(&expected_prefix) else {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!("display_endpoint '{endpoint}' deve iniciar com '{expected_prefix}'"),
        });
    };
    match backend {
        DesktopDisplayBackend::Xvfb => {
            let display_num: u16 =
                suffix
                    .parse()
                    .map_err(|_| DesktopSandboxError::HostEscapeAttempt {
                        reason: format!("número de display Xvfb inválido em '{endpoint}'"),
                    })?;
            if display_num == 0 {
                return Err(DesktopSandboxError::HostEscapeAttempt {
                    reason: "display :0 é reservado ao host e proibido no sandbox".into(),
                });
            }
        }
        DesktopDisplayBackend::Wayland => {
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DesktopSandboxError::HostEscapeAttempt {
                    reason: format!("sufixo Wayland inválido em '{endpoint}'"),
                });
            }
        }
    }
    Ok(())
}

fn validate_a11y_node_id(node_id: &str) -> Result<(), DesktopSandboxError> {
    if node_id.trim().is_empty() || node_id.len() > 128 {
        return Err(DesktopSandboxError::InvalidMcpPayload(
            "target_node_id deve ter entre 1 e 128 caracteres".into(),
        ));
    }
    if contains_host_escape_markers(node_id) {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!("target_node_id referencia recurso externo ao sandbox: '{node_id}'"),
        });
    }
    if !node_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!(
                "target_node_id contém caracteres fora do padrão do sandbox: '{node_id}'"
            ),
        });
    }
    if node_id.starts_with(':') {
        return Err(DesktopSandboxError::HostEscapeAttempt {
            reason: format!("target_node_id não pode referenciar display X11 '{node_id}'"),
        });
    }
    Ok(())
}

fn contains_host_escape_markers(value: &str) -> bool {
    if value.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    lower.contains("..")
        || lower.contains('\\')
        || lower.starts_with("host://")
        || lower.starts_with("file://")
        || lower.starts_with("ssh://")
        || lower.starts_with("tcp://")
        || lower.starts_with("unix:")
        || lower.starts_with("abstract:")
        || lower.starts_with("/tmp/.x11-unix")
        || lower.starts_with("/run/user")
        || lower.starts_with("/etc/")
        || lower.starts_with("/home/")
        || lower.starts_with("/proc/")
        || lower.starts_with("/sys/")
        || lower.starts_with("/dev/")
        || lower.starts_with("localhost:")
        || lower.starts_with("127.0.0.1:")
        || lower.starts_with(":0")
        || lower.contains("/tmp/.x11-unix")
        || lower.contains("/run/user/")
}
