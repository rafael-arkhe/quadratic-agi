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
pub use autonomy::{
    Action, ActionContext, AutonomyLimits, DefaultPolicy, EpistemicEconomicContext, EpochMetadata,
    ExecutionRecordProof, Operation, Policy, RsiEvidencePayload, RsiUpdatePayload, RsiUpdateSpec,
};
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
pub use executor::{AuthorizedAction, Effect, Executor};
pub use registry::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

use std::sync::Arc;

use arkhe_evidence_client::EvidentialLogClient;

/// Kernel fail-closed vinculado a um cliente remoto [`EvidentialLogClient`].
///
/// Crates operacionais (`arkhe-core`) não têm acesso ao servidor do daemon
/// nem a `EvidenceChain` em tempo de compilação:
///
/// ```compile_fail
/// use arkhe_evidence_service::TeeEvidentialService;
/// ```
///
/// ```compile_fail
/// use arkhe_evidence_client::EvidenceChain;
/// ```
pub struct ArkheKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

impl<P: Policy> ArkheKernel<P> {
    /// Cria o kernel exigindo explicitamente um cliente remoto compartilhado
    /// [`EvidentialLogClient`] (sem daemon em processo).
    pub fn new(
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

    pub fn with_evidential_client(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self::new(gate, limits, capabilities, evidential_client)
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Autoriza uma ação. Retorna um token que o executor exige.
    ///
    /// Regista cada decisão de autorização no serviço evidencial remoto em modo
    /// fail-closed com carimbo monotônico emitido pelo enclave: se o registo
    /// falhar, a autorização é negada.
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
                    verified_invariants: self.gate.covered_invariants(),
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
            .append(payload)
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
        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let kernel = ArkheKernel::new(
            allowing_gate(),
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
            client,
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
        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("read".into()));
        let kernel = ArkheKernel::new(allowing_gate(), AutonomyLimits::default(), caps, client);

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
        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        let empty_kernel = ArkheKernel::new(
            FailClosedGate::new(),
            limits,
            CapabilityNamespace::new(),
            Arc::clone(&client),
        );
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
            Arc::clone(&client),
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
            client,
        );
        assert!(matches!(
            unevaluated_kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { .. })
        ));
    }

    #[test]
    fn kernel_authorizes_consequential_when_explicitly_enabled_and_executes() {
        use crate::contracts::{to_vec_canonical, WorkerExecutionRecord, DID};
        use crate::evidence::{generate_ed25519_keypair, sign_ed25519};

        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };

        // Gate parcial sem cobertura de WriteFile deve falhar em modo fail-closed.
        let partial_kernel =
            ArkheKernel::new(allowing_gate(), limits, caps.clone(), Arc::clone(&client));
        assert!(partial_kernel
            .authorize(&Action::new(Operation::WriteFile))
            .is_err());

        let mut gate = FailClosedGate::new();
        gate.register(Box::new(KernelInvariantVerifier));
        let kernel = ArkheKernel::new(
            gate,
            AutonomyLimits {
                policy: DefaultPolicy,
                allow_consequential: true,
            },
            caps,
            Arc::clone(&client),
        );

        let (pk, sk) = generate_ed25519_keypair();
        let record = WorkerExecutionRecord {
            record_hash: ContentHash::blake3(b"rec-write"),
            prev_hash: ContentHash::blake3(b"prev-write"),
            worker_id: DID("did:arkhe:worker-1".into()),
            intent_digest: ContentHash::blake3(b"intent-write"),
            execution_status: 0,
            output_payload_hash: ContentHash::blake3(b"out-write"),
            timestamp: 1_790_000_000,
        };
        let mut proof = ExecutionRecordProof {
            record,
            self_check_passed: true,
            signature: [0u8; 64],
            signer_public_key: pk,
            trusted_signers: vec![pk.to_vec()],
        };
        proof.signature = sign_ed25519(&sk, &proof.signing_message().unwrap()).unwrap();

        let canonical_payload = to_vec_canonical(&"write-op").unwrap();
        let payload_digest = ContentHash::blake3(&canonical_payload);
        let action = Action::with_context(
            Operation::WriteFile,
            ActionContext {
                required_capability: Some("write".into()),
                proof_digest: Some(ContentHash::blake3(b"proof-write")),
                canonical_payload: Some(canonical_payload),
                payload_digest: Some(payload_digest),
                journal_idempotency_id: Some("journal-write-1".into()),
                execution_record: Some(proof),
                ..ActionContext::default()
            },
        );

        let auth = kernel.authorize(&action).expect(
            "explicitly enabled consequential operation with valid context should be authorized",
        );
        for inv in applicable_invariants(&Operation::WriteFile) {
            assert!(auth.verified_invariants().contains(inv));
        }

        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect, client);
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }
}
