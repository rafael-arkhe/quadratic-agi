//! Kernel fail-closed para agentes autónomos verificáveis.

pub mod artifact;
pub mod canonical;
pub mod contracts;
pub mod digest;
pub mod evidence;

pub mod autonomy;
pub mod capabilities;
pub mod enforcement;
pub mod executor;
pub mod registry;

pub use artifact::{
    validate_file_path, ArkheFileExtension, ArtifactLayer, ExtensionStatus,
    FileClassificationError, FileValidationError, FileValidationOutcome,
};
pub use autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation, Policy};
pub use capabilities::{Capability, CapabilityNamespace};
pub use contracts::{
    AuthorizationDecision, CanonicalError, ContentHash, MMRProfile, WorkIntent,
    WorkerExecutionRecord, DID,
};
pub use digest::{ContentAddressed, DigestError, EvidenceRef};
pub use enforcement::{
    applicable_invariants, AntiExpansionVerifier, FailClosedGate, KernelInvariantVerifier, Verdict,
    Verifier,
};
pub use executor::{AuthorizedAction, Effect, Executor, GovernanceApprovalHook};
pub use registry::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

use std::sync::Arc;

use arkhe_wormgraph::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, EvidentialLogClient,
    FailClosedErrorClient,
};

pub struct ArkheKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

impl<P: Policy> ArkheKernel<P> {
    pub fn new(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
    ) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client()
            .unwrap_or_else(|e| Arc::new(FailClosedErrorClient::new(e.to_string())));
        Self::with_evidential_client(gate, limits, capabilities, evidential_client)
    }

    pub fn with_evidential_client(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            gate,
            limits,
            capabilities,
            evidential_client,
        }
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Autoriza uma ação. Retorna um token que o executor exige.
    ///
    /// Regista cada decisão de autorização no daemon evidencial isolado em modo
    /// fail-closed: se o registo falhar, a autorização é negada.
    ///
    /// ATENÇÃO: este método NÃO executa efeitos. A execução obrigatória
    /// é feita por `Executor::run`, que exige `AuthorizedAction`.
    pub fn authorize(&self, action: &Action) -> Result<AuthorizedAction, Verdict> {
        let decision = if !self.limits.permits(action) {
            Err(Verdict::Denied {
                reason: "autonomy limit exceeded".into(),
            })
        } else {
            match self.gate.evaluate_strict(action) {
                Verdict::Allowed => Ok(AuthorizedAction {
                    action: action.clone(),
                    capabilities: self.capabilities.clone(),
                }),
                Verdict::Denied { reason } => Err(Verdict::Denied { reason }),
                Verdict::NotEvaluated => Err(Verdict::Denied {
                    reason: "verification not evaluated; fail-closed".into(),
                }),
            }
        };

        let event = serde_json::json!({
            "kind": "kernel.authorize",
            "operation": format!("{:?}", action.operation),
            "outcome": match &decision {
                Ok(_) => "allowed".to_string(),
                Err(Verdict::Denied { reason }) => format!("denied:{reason}"),
                Err(Verdict::NotEvaluated) => "not_evaluated".to_string(),
                Err(Verdict::Allowed) => "allowed".to_string(),
            },
        });
        let payload = serde_json::to_vec(&event).map_err(|e| Verdict::Denied {
            reason: format!("evidential serialization failed closed: {e}"),
        })?;
        self.evidential_client
            .append(payload, current_unix_timestamp())
            .map_err(|e| Verdict::Denied {
                reason: format!("evidential log failed closed: {e}"),
            })?;

        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct AlwaysAllowed;
    impl Verifier for AlwaysAllowed {
        fn name(&self) -> &str {
            "always-allowed"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[
                ArkheInvariant::InvArkhe01,
                ArkheInvariant::InvArkhe02,
                ArkheInvariant::InvArkhe03,
            ]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Pass
        }
    }

    struct AlwaysDenied;
    impl Verifier for AlwaysDenied {
        fn name(&self) -> &str {
            "always-denied"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[
                ArkheInvariant::InvArkhe01,
                ArkheInvariant::InvArkhe02,
                ArkheInvariant::InvArkhe03,
            ]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Fail
        }
    }

    struct NeverEvaluated;
    impl Verifier for NeverEvaluated {
        fn name(&self) -> &str {
            "never-evaluated"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[
                ArkheInvariant::InvArkhe01,
                ArkheInvariant::InvArkhe02,
                ArkheInvariant::InvArkhe03,
            ]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Inconclusive
        }
    }

    struct RecordingEffect {
        calls: Mutex<Vec<Operation>>,
    }

    impl Effect for RecordingEffect {
        fn apply(&self, action: &Action) -> Result<(), String> {
            self.calls.lock().unwrap().push(action.operation.clone());
            Ok(())
        }
    }

    fn allowing_gate() -> FailClosedGate {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysAllowed));
        gate
    }

    #[test]
    fn default_autonomy_limits_deny_consequential_operations() {
        let kernel = ArkheKernel::new(
            allowing_gate(),
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
        );

        for op in [
            Operation::WriteFile,
            Operation::NetworkCall,
            Operation::ModelUpdate,
            Operation::Replicate,
        ] {
            let verdict = kernel.authorize(&Action::new(op));
            assert!(matches!(
                verdict,
                Err(Verdict::Denied { ref reason }) if reason == "autonomy limit exceeded"
            ));
        }
    }

    #[test]
    fn default_autonomy_limits_permit_non_consequential_operations() {
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("read".into()));
        let kernel = ArkheKernel::new(allowing_gate(), AutonomyLimits::default(), caps);

        for op in [Operation::Test, Operation::ReadFile] {
            let action = Action::new(op.clone());
            let auth = kernel
                .authorize(&action)
                .expect("non-consequential action should be authorized");
            assert_eq!(auth.action(), &action);
            assert!(auth.capabilities().has(&Capability("read".into())));
        }
    }

    #[test]
    fn kernel_denies_when_gate_is_empty_or_denies_or_not_evaluated() {
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        let empty_kernel =
            ArkheKernel::new(FailClosedGate::new(), limits, CapabilityNamespace::new());
        assert!(matches!(
            empty_kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { .. })
        ));

        let mut denied_gate = FailClosedGate::new();
        denied_gate.register(Box::new(AlwaysDenied));
        let denied_kernel = ArkheKernel::new(
            denied_gate,
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
        );
        assert!(matches!(
            denied_kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { ref reason }) if reason.contains("always-denied")
        ));

        let mut unevaluated_gate = FailClosedGate::new();
        unevaluated_gate.register(Box::new(NeverEvaluated));
        let unevaluated_kernel = ArkheKernel::new(
            unevaluated_gate,
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
        );
        assert!(matches!(
            unevaluated_kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { .. })
        ));
    }

    struct FullCoverageAllowed;
    impl Verifier for FullCoverageAllowed {
        fn name(&self) -> &str {
            "full-coverage-allowed"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &ArkheInvariant::ALL
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Pass
        }
    }

    #[test]
    fn kernel_authorizes_consequential_when_explicitly_enabled_and_executes() {
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(FullCoverageAllowed));
        let kernel = ArkheKernel::new(gate, limits, caps);

        let auth = kernel
            .authorize(&Action::new(Operation::WriteFile))
            .expect("explicitly enabled consequential operation should be authorized");

        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }

    #[test]
    fn kernel_strict_gate_denies_consequential_ops_with_only_default_verifiers() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(KernelInvariantVerifier));
        gate.register(Box::new(AntiExpansionVerifier));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        let kernel = ArkheKernel::new(gate, limits, CapabilityNamespace::new());

        assert!(kernel.authorize(&Action::new(Operation::Test)).is_ok());
        assert!(kernel.authorize(&Action::new(Operation::ReadFile)).is_ok());

        for op in [
            Operation::WriteFile,
            Operation::NetworkCall,
            Operation::ModelUpdate,
            Operation::Replicate,
        ] {
            let verdict = kernel.authorize(&Action::new(op));
            assert!(
                matches!(
                    verdict,
                    Err(Verdict::Denied { ref reason })
                        if reason.contains("missing verifiers for required invariants")
                ),
                "expected fail-closed denial for missing invariants, got {verdict:?}"
            );
        }
    }
}
