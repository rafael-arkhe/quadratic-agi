//! Gate fail-closed conectado ao registro tipado `ArkheInvariant` e `VerificationOutcome`.

use std::collections::BTreeSet;

use crate::autonomy::{Action, Operation};
use crate::registry::{ArkheInvariant, VerificationOutcome};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied { reason: String },
    NotEvaluated,
}

/// Todo verificador do kernel deve declarar explicitamente quais invariantes cobre
/// e emitir um `VerificationOutcome` discreto (`Pass`, `Fail` ou `Inconclusive`).
pub trait Verifier: Send + Sync {
    fn name(&self) -> &str;
    fn covered_invariants(&self) -> &[ArkheInvariant];
    fn verify(&self, action: &Action) -> VerificationOutcome;
}

/// Retorna os invariantes constitucionais mínimos aplicáveis a cada operação do kernel.
pub const fn applicable_invariants(operation: &Operation) -> &'static [ArkheInvariant] {
    match operation {
        Operation::Test | Operation::ReadFile => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
        ],
        Operation::WriteFile => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe05,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe16,
        ],
        Operation::NetworkCall => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe11,
            ArkheInvariant::InvArkhe12,
            ArkheInvariant::InvArkhe13,
        ],
        Operation::ModelUpdate => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe09,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe14,
            ArkheInvariant::InvArkhe15,
            ArkheInvariant::InvArkhe16,
            ArkheInvariant::InvArkhe17,
        ],
        Operation::Replicate => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe16,
            ArkheInvariant::InvArkhe17,
            ArkheInvariant::InvArkhe18,
        ],
    }
}

/// Verificador determinístico padrão do kernel que cobre apenas os invariantes
/// efetivamente verificados de forma determinística no runtime (`INV-ARKHE-01`,
/// `INV-ARKHE-02`, `INV-ARKHE-03` e `INV-ARKHE-16`).
pub struct KernelInvariantVerifier;

impl KernelInvariantVerifier {
    pub const COVERED: [ArkheInvariant; 4] = [
        ArkheInvariant::InvArkhe01,
        ArkheInvariant::InvArkhe02,
        ArkheInvariant::InvArkhe03,
        ArkheInvariant::InvArkhe16,
    ];
}

impl Verifier for KernelInvariantVerifier {
    fn name(&self) -> &str {
        "kernel-deterministic-invariant-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match action.operation {
            Operation::Replicate => VerificationOutcome::Fail,
            Operation::Test
            | Operation::ReadFile
            | Operation::WriteFile
            | Operation::NetworkCall
            | Operation::ModelUpdate => VerificationOutcome::Pass,
        }
    }
}

/// Verificador determinístico de contenção contra expansão autônoma (INV-ARKHE-18).
pub struct AntiExpansionVerifier;

impl AntiExpansionVerifier {
    pub const COVERED: [ArkheInvariant; 1] = [ArkheInvariant::InvArkhe18];
}

impl Verifier for AntiExpansionVerifier {
    fn name(&self) -> &str {
        "anti-autonomous-expansion-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match action.operation {
            Operation::Replicate => VerificationOutcome::Fail,
            _ => VerificationOutcome::Pass,
        }
    }
}

pub struct FailClosedGate {
    verifiers: Vec<Box<dyn Verifier>>,
    required_invariants: BTreeSet<ArkheInvariant>,
}

impl FailClosedGate {
    pub fn new() -> Self {
        Self {
            verifiers: Vec::new(),
            required_invariants: BTreeSet::new(),
        }
    }

    pub fn with_required_invariants<I>(invariants: I) -> Self
    where
        I: IntoIterator<Item = ArkheInvariant>,
    {
        Self {
            verifiers: Vec::new(),
            required_invariants: invariants.into_iter().collect(),
        }
    }

    pub fn require_invariant(&mut self, invariant: ArkheInvariant) {
        self.required_invariants.insert(invariant);
    }

    pub fn register(&mut self, verifier: Box<dyn Verifier>) {
        self.verifiers.push(verifier);
    }

    /// Conjunto de todos os invariantes declarados pelos verificadores registrados.
    pub fn covered_invariants(&self) -> BTreeSet<ArkheInvariant> {
        let mut covered = BTreeSet::new();
        for v in &self.verifiers {
            for inv in v.covered_invariants() {
                covered.insert(*inv);
            }
        }
        covered
    }

    /// Retorna os invariantes obrigatórios que não possuem nenhum verificador registrado.
    pub fn missing_invariants(&self, required: &[ArkheInvariant]) -> Vec<ArkheInvariant> {
        let covered = self.covered_invariants();
        required
            .iter()
            .copied()
            .filter(|inv| !covered.contains(inv))
            .collect()
    }

    /// Fail-closed:
    /// - Lista vazia → `Denied`.
    /// - Qualquer verificador sem invariantes declarados → `Denied`.
    /// - Qualquer invariante obrigatório sem verificador registrado → `Denied`.
    /// - Qualquer `VerificationOutcome::Fail` ou `VerificationOutcome::Inconclusive` → `Denied`.
    /// - Todos os verificadores devem retornar `VerificationOutcome::Pass`.
    pub fn evaluate(&self, action: &Action) -> Verdict {
        let required: Vec<ArkheInvariant> = self.required_invariants.iter().copied().collect();
        self.evaluate_with_requirements(action, &required)
    }

    /// Avalia a ação exigindo cobertura explícita de todos os `applicable_invariants(&action.operation)`
    /// além de quaisquer invariantes configurados em `self.required_invariants`.
    pub fn evaluate_strict(&self, action: &Action) -> Verdict {
        let mut required: BTreeSet<ArkheInvariant> = self.required_invariants.clone();
        required.extend(applicable_invariants(&action.operation).iter().copied());
        let list: Vec<ArkheInvariant> = required.into_iter().collect();
        self.evaluate_with_requirements(action, &list)
    }

    pub fn evaluate_with_requirements(
        &self,
        action: &Action,
        required: &[ArkheInvariant],
    ) -> Verdict {
        if self.verifiers.is_empty() {
            return Verdict::Denied {
                reason: "no verifiers configured; fail-closed".into(),
            };
        }

        for v in &self.verifiers {
            if v.covered_invariants().is_empty() {
                return Verdict::Denied {
                    reason: format!("verifier {} declares no covered invariants", v.name()),
                };
            }
        }

        let missing = self.missing_invariants(required);
        if !missing.is_empty() {
            let missing_ids: Vec<&str> = missing.iter().map(|inv| inv.id()).collect();
            return Verdict::Denied {
                reason: format!(
                    "missing verifiers for required invariants: {}",
                    missing_ids.join(", ")
                ),
            };
        }

        for v in &self.verifiers {
            match v.verify(action) {
                VerificationOutcome::Pass => continue,
                VerificationOutcome::Fail => {
                    return Verdict::Denied {
                        reason: format!("verifier {} failed", v.name()),
                    };
                }
                VerificationOutcome::Inconclusive => {
                    return Verdict::Denied {
                        reason: format!("verifier {} returned inconclusive; fail-closed", v.name()),
                    };
                }
            }
        }

        Verdict::Allowed
    }
}

impl Default for FailClosedGate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::{Action, Operation};

    struct AlwaysPass;
    impl Verifier for AlwaysPass {
        fn name(&self) -> &str {
            "always-pass"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe01]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Pass
        }
    }

    struct AlwaysFail;
    impl Verifier for AlwaysFail {
        fn name(&self) -> &str {
            "always-fail"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe03]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Fail
        }
    }

    struct AlwaysInconclusive;
    impl Verifier for AlwaysInconclusive {
        fn name(&self) -> &str {
            "always-inconclusive"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe02]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Inconclusive
        }
    }

    struct UndeclaredVerifier;
    impl Verifier for UndeclaredVerifier {
        fn name(&self) -> &str {
            "undeclared"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Pass
        }
    }

    #[test]
    fn empty_gate_denies() {
        let gate = FailClosedGate::new();
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn all_allowed_passes() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysPass));
        let action = Action::new(Operation::Test);
        assert_eq!(gate.evaluate(&action), Verdict::Allowed);
    }

    #[test]
    fn any_denied_denies() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysPass));
        gate.register(Box::new(AlwaysFail));
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn inconclusive_denies() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysInconclusive));
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn verifier_without_declared_invariants_denies() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(UndeclaredVerifier));
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn missing_required_invariant_denies() {
        let mut gate = FailClosedGate::with_required_invariants([
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe18,
        ]);
        gate.register(Box::new(AlwaysPass));
        let action = Action::new(Operation::WriteFile);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn kernel_verifiers_allow_non_consequential_and_deny_uncovered_consequential_ops() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(KernelInvariantVerifier));
        gate.register(Box::new(AntiExpansionVerifier));

        assert_eq!(
            KernelInvariantVerifier::COVERED,
            [
                ArkheInvariant::InvArkhe01,
                ArkheInvariant::InvArkhe02,
                ArkheInvariant::InvArkhe03,
                ArkheInvariant::InvArkhe16,
            ]
        );

        assert_eq!(
            gate.evaluate_strict(&Action::new(Operation::Test)),
            Verdict::Allowed
        );
        assert_eq!(
            gate.evaluate_strict(&Action::new(Operation::ReadFile)),
            Verdict::Allowed
        );

        for op in [
            Operation::WriteFile,
            Operation::NetworkCall,
            Operation::ModelUpdate,
            Operation::Replicate,
        ] {
            assert!(matches!(
                gate.evaluate_strict(&Action::new(op)),
                Verdict::Denied { ref reason }
                    if reason.contains("missing verifiers for required invariants")
            ));
        }
    }
}
