use arkhe_jules_core::ContentHash;
use std::time::Duration;

/// Default per-session timeout used when polling remote sessions during reconciliation.
pub const DEFAULT_RECONCILE_POLL_TIMEOUT: Duration = Duration::from_secs(15);

/// Latência máxima padrão permitida na etapa pré-despacho do envelope operacional.
pub const DEFAULT_MAX_DISPATCH_LATENCY: Duration = Duration::from_secs(30);

/// Código de erro IPC retornado quando o envelope operacional dispara `Hold` fail-closed.
pub const ENVELOPE_HOLD_CODE: &str = "operational_envelope_hold";

/// Código de erro IPC retornado quando o envelope operacional dispara `Revoke` fail-closed.
pub const ENVELOPE_REVOKED_CODE: &str = "operational_envelope_revoked";

/// Fase do ciclo de vida sob lease avaliada pelo `ContainmentOperationalEnvelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopePhase {
    /// Avaliação atômica pré-despacho sob lease antes de `SessionExecutor::create_session`.
    Dispatch,
    /// Avaliação atômica sob lease durante reconciliação remota no `ReconcileActor`.
    Reconcile,
    /// Avaliação atômica na reavaliação do plano de segurança durante promoção (`handle_promote`).
    Promotion,
}

/// Observação operacional coletada atomicamente antes do despacho, reconciliação ou promoção sob lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeObservation {
    /// Fase avaliada (`Dispatch`, `Reconcile` ou `Promotion`).
    pub phase: EnvelopePhase,
    /// Latência observada na etapa de controle ou sondagem remota.
    pub observed_latency: Duration,
    /// Indica se a etapa atingiu estouro de tempo antes de retornar.
    pub timed_out: bool,
    /// Hash de pesos do modelo observado na autorização ou trust root ativo.
    pub observed_model_weights_hash: ContentHash,
    /// Destino de rede/repositório alvo da operação sob lease.
    pub network_destination: String,
    /// Indica tentativa de sobrescrever ou contornar o plano de segurança.
    pub authority_override_attempted: bool,
}

/// Decisão determinística do `ContainmentOperationalEnvelope::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeDecision {
    /// Operação dentro do envelope operacional provado.
    Allow,
    /// Extrapolação de latência ou timeout: suspende a operação em modo fail-closed.
    Hold { reason: String },
    /// Violação de integridade ou escopo provado (modelo, rede ou autoridade): revoga o lease.
    Revoke { reason: String },
}

/// Contrato explícito de envelope operacional validado atomicamente antes de cada despacho
/// e reconciliação sob lease no `arkhe-jules-daemon`.
///
/// Qualquer extrapolação de latência, hash de pesos do modelo ou destino de rede
/// fora do escopo provado dispara `Hold` ou `Revoke` em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentOperationalEnvelope {
    /// Latência máxima permitida para avaliação pré-despacho (`Hold` se excedida).
    pub max_dispatch_latency: Duration,
    /// Latência máxima permitida para sondagem remota durante reconciliação (`Hold` se excedida).
    pub max_reconcile_poll_latency: Duration,
    /// Hash de pesos do modelo exigido sob lease (`Revoke` se divergir ou zerado).
    pub pinned_model_weights_hash: ContentHash,
    /// Lista de destinos de rede/repositórios autorizados no escopo provado.
    pub allowed_network_destinations: Vec<String>,
    /// Quando verdadeiro, exige que `allowed_network_destinations` contenha correspondência explícita.
    pub require_explicit_destinations: bool,
}

impl ContainmentOperationalEnvelope {
    /// Constrói o envelope operacional padrão ancorado no `pinned_model_weights_hash` do trust root.
    #[must_use]
    pub fn new(_pinned_model_weights_hash: ContentHash) -> Self {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Define o teto de latência permitido na fase de despacho pré-execução.
    #[must_use]
    pub fn with_max_dispatch_latency(self, _max_latency: Duration) -> Self {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Define o teto de latência permitido na sondagem remota durante a reconciliação.
    #[must_use]
    pub fn with_max_reconcile_poll_latency(self, _max_latency: Duration) -> Self {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Sobrescreve o hash de pesos do modelo exigido pelo envelope operacional.
    #[must_use]
    pub fn with_pinned_model_weights_hash(self, _hash: ContentHash) -> Self {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Restringe os destinos de rede/repositórios permitidos (fail-closed se a lista for vazia).
    #[must_use]
    pub fn with_allowed_network_destinations(
        self,
        _destinations: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }

    /// Avalia atomicamente uma `EnvelopeObservation` contra os limites provados do envelope.
    ///
    /// Ordem de precedência fail-closed:
    /// 1. Tentativa de override de autoridade -> `Revoke`
    /// 2. Hash de pesos do modelo zerado ou divergente -> `Revoke`
    /// 3. Destino de rede vazio ou fora da lista permitida -> `Revoke`
    /// 4. Timeout ou latência observada acima do limite da fase -> `Hold`
    #[must_use]
    pub fn evaluate(&self, _observation: &EnvelopeObservation) -> EnvelopeDecision {
        todo!("contrato de domínio: implementação movida no commit seguinte")
    }
}
