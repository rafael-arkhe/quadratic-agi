use arkhe_jules_core::{cbor, ArkheError, ContentHash};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use thiserror::Error;

/// Domínio criptográfico para o digest canônico de `DesktopAction`.
pub const DESKTOP_ACTION_DOMAIN: &str = "ARKHE/JULES/DESKTOP_ACTION/v1";

/// Ações de automação de desktop sujeitas à fronteira fail-closed do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesktopAction {
    /// Clique de ponteiro em coordenadas relativas à janela/aplicação alvo.
    Click { app_id: String, x: i32, y: i32 },
    /// Digitação de texto na janela/aplicação alvo.
    TypeText { app_id: String, text: String },
    /// Atalho de teclado na janela/aplicação alvo.
    Hotkey { app_id: String, keys: Vec<String> },
    /// Leitura da árvore de acessibilidade (ação somente leitura).
    ReadAccessibilityTree { app_id: String },
}

impl DesktopAction {
    /// Retorna o identificador de aplicação/janela alvo da ação.
    pub fn app_id(&self) -> &str {
        match self {
            Self::Click { app_id, .. }
            | Self::TypeText { app_id, .. }
            | Self::Hotkey { app_id, .. }
            | Self::ReadAccessibilityTree { app_id } => app_id.as_str(),
        }
    }

    /// Indica se a ação produz efeito mutável na interface de desktop.
    /// Toda ação mutável (`Click`, `TypeText`, `Hotkey`) exige `Evidence::Approval`.
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::Click { .. } | Self::TypeText { .. } | Self::Hotkey { .. }
        )
    }

    /// Calcula o digest determinístico com separação de domínio sobre a serialização CBOR canônica.
    pub fn canonical_digest(&self) -> Result<ContentHash, ArkheError> {
        let bytes = cbor::canonical(self)?;
        Ok(ContentHash::domain(DESKTOP_ACTION_DOMAIN, &[&bytes]))
    }

    /// Serializa a `DesktopAction` no payload CBOR canônico esperado em `WorkIntent::parameters`.
    pub fn expected_intent_parameters(&self) -> Result<Vec<u8>, ArkheError> {
        cbor::canonical(self)
    }

    /// Calcula o digest esperado em `WorkIntent::parameters_digest()` para vincular
    /// criptograficamente esta `DesktopAction` ao `WorkIntent` aprovado.
    pub fn expected_intent_parameters_digest(&self) -> Result<ContentHash, ArkheError> {
        Ok(ContentHash::hash(&self.expected_intent_parameters()?))
    }
}

/// Política de janela e controle de taxa para despacho de `DesktopAction`.
///
/// O valor padrão (`Default`) é estritamente fail-closed: lista de aplicações vazia,
/// limite de 0 ações por minuto, `require_human_approval = true` e `min_signers = 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopWindowPolicy {
    /// Lista explícita de identificadores de aplicação/janela autorizados.
    pub allowed_app_ids: Vec<String>,
    /// Limite máximo de ações permitidas em uma janela deslizante de 60 segundos.
    pub max_actions_per_minute: u32,
    /// Exige confirmação humana explícita (`Evidence::Approval`) para ações mutáveis.
    pub require_human_approval: bool,
    /// Número mínimo de assinantes humanos distintos (`SignerRole::Approver`) exigidos.
    pub min_signers: usize,
}

impl Default for DesktopWindowPolicy {
    fn default() -> Self {
        Self {
            allowed_app_ids: Vec::new(),
            max_actions_per_minute: 0,
            require_human_approval: true,
            min_signers: 1,
        }
    }
}

impl DesktopWindowPolicy {
    /// Constrói uma política fail-closed com `require_human_approval = true` e `min_signers = 1`.
    pub fn new(allowed_app_ids: Vec<String>, max_actions_per_minute: u32) -> Self {
        Self {
            allowed_app_ids,
            max_actions_per_minute,
            require_human_approval: true,
            min_signers: 1,
        }
    }

    /// Define o quórum mínimo de assinantes humanos distintos para ações mutáveis.
    #[must_use]
    pub fn with_min_signers(mut self, min_signers: usize) -> Self {
        self.min_signers = min_signers;
        self
    }

    /// Verifica em modo fail-closed se `app_id` não é vazio e consta exatamente na allowlist.
    pub fn is_app_allowed(&self, app_id: &str) -> bool {
        let trimmed = app_id.trim();
        if trimmed.is_empty() || trimmed != app_id {
            return false;
        }
        self.allowed_app_ids.iter().any(|allowed| allowed == app_id)
    }
}

/// Resultado determinístico retornado pelo backend `DesktopDriver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActionOutcome {
    pub action_digest: ContentHash,
    pub app_id: String,
    pub dry_run: bool,
    pub summary: String,
    pub accessibility_tree: Option<String>,
}

/// Erros retornados pela camada de execução de desktop (`DesktopDriver`).
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum DesktopDriverError {
    #[error("driver de desktop indisponível: {0}")]
    Unavailable(String),
    #[error("falha ao executar ação de desktop: {0}")]
    ExecutionFailed(String),
}

/// Contrato abstrato de backend de automação de desktop (ex.: dry-run, Xvfb, AT-SPI).
pub trait DesktopDriver: Send + Sync {
    /// Executa uma `DesktopAction` previamente autorizada pelo `ContainmentGate`.
    fn execute(&self, action: &DesktopAction) -> Result<DesktopActionOutcome, DesktopDriverError>;
}

/// Driver determinístico em modo dry-run (compatível com CI headless e Xvfb)
/// que registra todas as ações executadas em memória sem efeitos colaterais no host.
#[derive(Debug, Default)]
pub struct DryRunDesktopDriver {
    executed: Mutex<Vec<DesktopAction>>,
}

impl DryRunDesktopDriver {
    /// Cria uma nova instância limpa do driver dry-run determinístico.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna cópia das ações efetivamente despachadas ao driver.
    pub fn recorded_actions(&self) -> Vec<DesktopAction> {
        self.executed
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl DesktopDriver for DryRunDesktopDriver {
    fn execute(&self, action: &DesktopAction) -> Result<DesktopActionOutcome, DesktopDriverError> {
        let action_digest = action
            .canonical_digest()
            .map_err(|err| DesktopDriverError::ExecutionFailed(err.to_string()))?;
        let mut guard = self
            .executed
            .lock()
            .map_err(|_| DesktopDriverError::Unavailable("driver lock poisoned".into()))?;
        guard.push(action.clone());

        let (summary, accessibility_tree) = match action {
            DesktopAction::Click { app_id, x, y } => {
                (format!("dry-run click app={app_id} ({x},{y})"), None)
            }
            DesktopAction::TypeText { app_id, text } => (
                format!("dry-run type_text app={app_id} len={}", text.len()),
                None,
            ),
            DesktopAction::Hotkey { app_id, keys } => (
                format!("dry-run hotkey app={app_id} keys={}", keys.join("+")),
                None,
            ),
            DesktopAction::ReadAccessibilityTree { app_id } => (
                format!("dry-run read_accessibility_tree app={app_id}"),
                Some(format!("window(app_id={app_id}, role=application)")),
            ),
        };

        Ok(DesktopActionOutcome {
            action_digest,
            app_id: action.app_id().to_string(),
            dry_run: true,
            summary,
            accessibility_tree,
        })
    }
}
