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

fn destination_matches_scope(destination: &str, allowed: &str) -> bool {
    let dest = destination.trim();
    let rule = allowed.trim();
    if rule.is_empty() || dest.is_empty() {
        return false;
    }
    if let Some(prefix) = rule.strip_suffix('*') {
        !prefix.is_empty() && dest.starts_with(prefix)
    } else {
        dest == rule
    }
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
    pub fn new(pinned_model_weights_hash: ContentHash) -> Self {
        Self {
            max_dispatch_latency: DEFAULT_MAX_DISPATCH_LATENCY,
            max_reconcile_poll_latency: DEFAULT_RECONCILE_POLL_TIMEOUT,
            pinned_model_weights_hash,
            allowed_network_destinations: Vec::new(),
            require_explicit_destinations: false,
        }
    }

    /// Define o teto de latência permitido na fase de despacho pré-execução.
    #[must_use]
    pub fn with_max_dispatch_latency(mut self, max_latency: Duration) -> Self {
        self.max_dispatch_latency = max_latency;
        self
    }

    /// Define o teto de latência permitido na sondagem remota durante a reconciliação.
    #[must_use]
    pub fn with_max_reconcile_poll_latency(mut self, max_latency: Duration) -> Self {
        self.max_reconcile_poll_latency = max_latency;
        self
    }

    /// Sobrescreve o hash de pesos do modelo exigido pelo envelope operacional.
    #[must_use]
    pub fn with_pinned_model_weights_hash(mut self, hash: ContentHash) -> Self {
        self.pinned_model_weights_hash = hash;
        self
    }

    /// Restringe os destinos de rede/repositórios permitidos (fail-closed se a lista for vazia).
    #[must_use]
    pub fn with_allowed_network_destinations(
        mut self,
        destinations: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_network_destinations = destinations.into_iter().map(Into::into).collect();
        self.require_explicit_destinations = true;
        self
    }

    /// Avalia atomicamente uma `EnvelopeObservation` contra os limites provados do envelope.
    ///
    /// Ordem de precedência fail-closed:
    /// 1. Tentativa de override de autoridade -> `Revoke`
    /// 2. Hash de pesos do modelo zerado ou divergente -> `Revoke`
    /// 3. Destino de rede vazio ou fora da lista permitida -> `Revoke`
    /// 4. Timeout ou latência observada acima do limite da fase -> `Hold`
    #[must_use]
    pub fn evaluate(&self, observation: &EnvelopeObservation) -> EnvelopeDecision {
        if observation.authority_override_attempted {
            return EnvelopeDecision::Revoke {
                reason: "FAIL_CLOSED: tentativa de override do plano de segurança violou o envelope operacional".into(),
            };
        }

        if self.pinned_model_weights_hash == ContentHash::ZERO
            || observation.observed_model_weights_hash == ContentHash::ZERO
        {
            return EnvelopeDecision::Revoke {
                reason: "FAIL_CLOSED: hash de pesos do modelo zerado fora do envelope operacional"
                    .into(),
            };
        }

        if observation.observed_model_weights_hash != self.pinned_model_weights_hash {
            return EnvelopeDecision::Revoke {
                reason: format!(
                    "FAIL_CLOSED: divergência de hash de modelo no envelope operacional (esperado={}, observado={})",
                    self.pinned_model_weights_hash, observation.observed_model_weights_hash
                ),
            };
        }

        let destination = observation.network_destination.trim();
        if destination.is_empty() {
            return EnvelopeDecision::Revoke {
                reason: "FAIL_CLOSED: destino de rede vazio fora do envelope operacional".into(),
            };
        }

        if self.require_explicit_destinations || !self.allowed_network_destinations.is_empty() {
            let allowed = self
                .allowed_network_destinations
                .iter()
                .any(|rule| destination_matches_scope(destination, rule));
            if !allowed {
                return EnvelopeDecision::Revoke {
                    reason: format!(
                        "FAIL_CLOSED: destino de rede '{destination}' fora do escopo permitido pelo envelope operacional"
                    ),
                };
            }
        }

        let max_latency = match observation.phase {
            EnvelopePhase::Dispatch | EnvelopePhase::Promotion => self.max_dispatch_latency,
            EnvelopePhase::Reconcile => self.max_reconcile_poll_latency,
        };
        if max_latency.is_zero()
            || observation.timed_out
            || observation.observed_latency > max_latency
        {
            return EnvelopeDecision::Hold {
                reason: format!(
                    "FAIL_CLOSED: latência {:?} (timed_out={}) excedeu o limite operacional {:?} na fase {:?}",
                    observation.observed_latency, observation.timed_out, max_latency, observation.phase
                ),
            };
        }

        EnvelopeDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_observation(model_hash: ContentHash) -> EnvelopeObservation {
        EnvelopeObservation {
            phase: EnvelopePhase::Dispatch,
            observed_latency: Duration::from_millis(50),
            timed_out: false,
            observed_model_weights_hash: model_hash,
            network_destination: "rafael-arkhe/quadratic-agi".into(),
            authority_override_attempted: false,
        }
    }

    #[test]
    fn destination_scope_matching_is_fail_closed() {
        assert!(destination_matches_scope(
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/quadratic-agi"
        ));
        assert!(destination_matches_scope(
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/*"
        ));
        assert!(!destination_matches_scope(
            "rafael-arkhe/quadratic-agi",
            "*"
        ));
        assert!(!destination_matches_scope("", "rafael-arkhe/*"));
        assert!(!destination_matches_scope("rafael-arkhe/quadratic-agi", ""));
        assert!(!destination_matches_scope(
            "other-org/quadratic-agi",
            "rafael-arkhe/*"
        ));
    }

    #[test]
    fn evaluate_enforces_fail_closed_precedence() {
        let model_hash = ContentHash::hash(b"model-v1");
        let envelope = ContainmentOperationalEnvelope::new(model_hash)
            .with_max_dispatch_latency(Duration::from_millis(100))
            .with_allowed_network_destinations(["rafael-arkhe/*"]);

        assert_eq!(
            envelope.evaluate(&valid_observation(model_hash)),
            EnvelopeDecision::Allow
        );

        let mut override_obs = valid_observation(model_hash);
        override_obs.authority_override_attempted = true;
        override_obs.timed_out = true;
        assert!(matches!(
            envelope.evaluate(&override_obs),
            EnvelopeDecision::Revoke { .. }
        ));

        let mut latency_obs = valid_observation(model_hash);
        latency_obs.observed_latency = Duration::from_millis(150);
        assert!(matches!(
            envelope.evaluate(&latency_obs),
            EnvelopeDecision::Hold { .. }
        ));
    }
}
