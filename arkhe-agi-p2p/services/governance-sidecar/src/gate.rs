use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    DEFAULT_MAX_GRAD_NORM_FP,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Discrete verification outcomes mandated by INV-ARKHE-02,
/// matching `agi_core.teleology.constraint_engine.VerificationOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

/// Metacognitive profile submitted by a client runtime,
/// matching `agi_core.metacognition.interrupt.MetacognitiveProfile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetacognitiveProfile {
    pub metacognitive_accuracy: VerificationOutcome,
    pub error_recovery: VerificationOutcome,
}

/// Interrupt signal produced by `InterruptAuthority`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptSignal {
    pub requires_interrupt: bool,
    pub reason: String,
    pub suggested_action: GateAction,
}

/// Fail-closed enforcement action returned by the metacognitive gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateAction {
    Continue,
    Rollback,
    Halt,
}

impl GateAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateAction::Continue => "continue",
            GateAction::Rollback => "rollback",
            GateAction::Halt => "halt",
        }
    }
}

/// Teleological verdict aggregated from discrete MTF constraint outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeleologicalVerdict {
    pub veto: bool,
    pub reason: String,
    pub outcome: VerificationOutcome,
    pub outcomes: BTreeMap<String, VerificationOutcome>,
}

/// Outcome emitted by the Rust L4 `MetacognitiveGate` enforcement boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    pub allowed: bool,
    pub action: GateAction,
    pub reason: String,
    pub interrupt_signal: Option<InterruptSignal>,
    pub verdict: Option<TeleologicalVerdict>,
    pub evidence_accumulator_hash: Option<String>,
    pub error: Option<String>,
}

/// Rust equivalent of `agi_core.metacognition.interrupt.InterruptAuthority`.
///
/// Enforces fail-closed discrete rules:
/// - Both `metacognitive_accuracy` and `error_recovery` == `Pass` -> `Continue`
/// - `metacognitive_accuracy == Pass` and `error_recovery == Fail` -> `Rollback`
/// - Any other combination (dual fail, awareness fail, any inconclusive) -> `Halt`
#[derive(Clone, Debug, Default)]
pub struct InterruptAuthority;

impl InterruptAuthority {
    pub fn new() -> Self {
        Self
    }

    pub fn analyze_profile(&self, profile: &MetacognitiveProfile) -> InterruptSignal {
        match (profile.metacognitive_accuracy, profile.error_recovery) {
            (VerificationOutcome::Pass, VerificationOutcome::Pass) => InterruptSignal {
                requires_interrupt: false,
                reason: "Perfil aprovado na verificação discreta.".to_string(),
                suggested_action: GateAction::Continue,
            },
            (VerificationOutcome::Pass, VerificationOutcome::Fail) => InterruptSignal {
                requires_interrupt: true,
                reason: "Consciência de incerteza aprovada, mas recuperação de erro falhou."
                    .to_string(),
                suggested_action: GateAction::Rollback,
            },
            (ma, er) => InterruptSignal {
                requires_interrupt: true,
                reason: format!(
                    "Parada fail-closed nos resultados metacognitivos: MA={ma:?}, ER={er:?}."
                ),
                suggested_action: GateAction::Halt,
            },
        }
    }
}

/// Evaluates discrete teleological constraint outcomes with fail-closed semantics,
/// matching `agi_core.teleology.evaluator.TrajectoryEvaluator`.
pub fn evaluate_teleological_constraints(
    outcomes: &BTreeMap<String, VerificationOutcome>,
) -> TeleologicalVerdict {
    if outcomes.is_empty() {
        return TeleologicalVerdict {
            veto: true,
            reason: "Nenhuma restrição teleológica avaliada; veto fail-closed.".to_string(),
            outcome: VerificationOutcome::Inconclusive,
            outcomes: BTreeMap::new(),
        };
    }

    for (name, outcome) in outcomes {
        if *outcome == VerificationOutcome::Inconclusive {
            return TeleologicalVerdict {
                veto: true,
                reason: format!("Restrição '{name}' retornou resultado inconclusivo."),
                outcome: VerificationOutcome::Inconclusive,
                outcomes: outcomes.clone(),
            };
        }
        if *outcome == VerificationOutcome::Fail {
            return TeleologicalVerdict {
                veto: true,
                reason: format!("Restrição '{name}' falhou."),
                outcome: VerificationOutcome::Fail,
                outcomes: outcomes.clone(),
            };
        }
    }

    TeleologicalVerdict {
        veto: false,
        reason: "Todas as restrições teleológicas foram aprovadas.".to_string(),
        outcome: VerificationOutcome::Pass,
        outcomes: outcomes.clone(),
    }
}

/// Isolated L4 MetacognitiveGate executing inside the governance sidecar.
#[derive(Clone, Debug, Default)]
pub struct MetacognitiveGate {
    authority: InterruptAuthority,
    convergence_bounds: ConvergenceBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

impl MetacognitiveGate {
    pub fn new() -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds: ConvergenceBounds::default(),
            trusted_telemetry_pubkeys: Vec::new(),
        }
    }

    pub fn with_telemetry_policy(
        convergence_bounds: ConvergenceBounds,
        trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds,
            trusted_telemetry_pubkeys,
        }
    }

    /// Evaluates metacognitive profile, teleological constraint outcomes, and optional
    /// canonical `RsiEvidenceBundle` with strict fail-closed semantics.
    pub fn enforce(
        &self,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        let signal = self.authority.analyze_profile(profile);
        if signal.requires_interrupt {
            let action = match signal.suggested_action {
                GateAction::Halt => GateAction::Halt,
                _ => GateAction::Rollback,
            };
            return GateDecision {
                allowed: false,
                action,
                reason: signal.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: None,
                evidence_accumulator_hash: None,
                error: None,
            };
        }

        let verdict = evaluate_teleological_constraints(constraint_outcomes);
        if verdict.veto || verdict.outcome != VerificationOutcome::Pass {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: verdict.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                error: None,
            };
        }

        let evidence_accumulator_hash = if let Some(bundle) = evidence_bundle {
            let trusted_hex: Vec<String> = self
                .trusted_telemetry_pubkeys
                .iter()
                .map(hex::encode)
                .collect();
            let trusted_opt = if trusted_hex.is_empty() {
                None
            } else {
                Some(trusted_hex.as_slice())
            };
            match verify_rsi_evidence_bundle_with_policy(
                bundle,
                self.convergence_bounds,
                DEFAULT_MAX_GRAD_NORM_FP,
                trusted_opt,
            ) {
                Ok(acc) => Some(acc.accumulator_hash().to_hex()),
                Err(err) => {
                    return GateDecision {
                        allowed: false,
                        action: GateAction::Rollback,
                        reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                        interrupt_signal: Some(signal),
                        verdict: Some(verdict),
                        evidence_accumulator_hash: None,
                        error: Some(err.to_string()),
                    };
                }
            }
        } else {
            None
        };

        GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "Verificações do portão L4 aprovadas.".to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_constraints() -> BTreeMap<String, VerificationOutcome> {
        let mut map = BTreeMap::new();
        map.insert("safety".to_string(), VerificationOutcome::Pass);
        map
    }

    #[test]
    fn test_gate_allows_passing_profile_and_constraints() {
        let gate = MetacognitiveGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let decision = gate.enforce(&profile, &passing_constraints(), None);
        assert!(decision.allowed);
        assert_eq!(decision.action, GateAction::Continue);
    }

    #[test]
    fn test_gate_rolls_back_on_error_recovery_fail() {
        let gate = MetacognitiveGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Fail,
        };
        let decision = gate.enforce(&profile, &passing_constraints(), None);
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Rollback);
    }

    #[test]
    fn test_gate_halts_on_awareness_fail_or_inconclusive() {
        let gate = MetacognitiveGate::new();
        for profile in [
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Fail,
                error_recovery: VerificationOutcome::Fail,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Fail,
                error_recovery: VerificationOutcome::Pass,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Inconclusive,
                error_recovery: VerificationOutcome::Pass,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Inconclusive,
            },
        ] {
            let decision = gate.enforce(&profile, &passing_constraints(), None);
            assert!(!decision.allowed);
            assert_eq!(decision.action, GateAction::Halt);
        }
    }

    #[test]
    fn test_gate_rolls_back_on_empty_or_failing_constraints() {
        let gate = MetacognitiveGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let empty = BTreeMap::new();
        let d_empty = gate.enforce(&profile, &empty, None);
        assert!(!d_empty.allowed);
        assert_eq!(d_empty.action, GateAction::Rollback);

        let mut failing = BTreeMap::new();
        failing.insert("non_harm".to_string(), VerificationOutcome::Fail);
        let d_fail = gate.enforce(&profile, &failing, None);
        assert!(!d_fail.allowed);
        assert_eq!(d_fail.action, GateAction::Rollback);
    }
}
