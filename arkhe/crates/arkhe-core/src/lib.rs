//! Kernel fail-closed para agentes autônomos verificáveis.

pub mod artifact;
pub mod canonical;
pub mod contracts;
pub mod digest;
pub mod evidence;
pub mod governance;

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
    Action, AutonomyLimits, DefaultPolicy, EpistemicClass, EpistemicEconomicTag,
    NetworkCallPayload, Operation, Policy, ReplicatePayload, SelfCheckResult,
    SignedWorkerExecutionRecord, WriteFilePayload, DOMAIN_ACTION, DOMAIN_WER_SIG,
};
pub use capabilities::{Capability, CapabilityNamespace};
pub use contracts::{
    AuthorizationDecision, CanonicalError, ContentHash, MMRProfile, WorkIntent,
    WorkerExecutionRecord, DID,
};
pub use digest::{ContentAddressed, DigestError, EvidenceRef};
pub use enforcement::{
    applicable_invariants, AntiExpansionVerifier, ConfinementVerifier, EpistemicEconomicVerifier,
    FailClosedGate, GovernanceGateVerifier, TcbEpistemicVerifier, Verdict, Verifier,
};
pub use evidence::{EvidenceVerifier, TrustStore, VerifiedRfc0002Record};
pub use executor::{AuthorizedAction, Effect, Executor, GovernanceApprovalHook};
pub use governance::{
    AuthorityOrigin, ConstitutionalEnvelope, GovernanceVerifier, GuardrailPolicyDelta,
    RsiUpdatePackage, RsiValidationEvidence,
};
pub use registry::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

use std::collections::BTreeSet;
use std::sync::Arc;

use arkhe_evidence_client::EvidentialLogClient;

/// **Legado fora do caminho canônico da AGI.**
///
/// O binário canônico de produção da AGI (conectando Cognição, Verificação Formal Lean 4,
/// Contenção fail-closed, Proveniência `PgWormGraph` e Execução `LiveDispatchPipeline`)
/// está consolidado em `arkhe-chain/orchestration/arkhe-runtime`.
///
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
#[deprecated(
    note = "Legado fora do caminho canônico; utilize arkhe-chain/orchestration/arkhe-runtime como runtime canônico da AGI."
)]
pub struct ArkheKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

#[allow(deprecated)]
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

    /// Autoriza uma ação executando sempre `evaluate_strict` e emitindo um token
    /// `AuthorizedAction` portador de prova vinculado ao digest canônico e aos invariantes verificados.
    ///
    /// Registra cada decisão de autorização no serviço evidencial remoto em modo
    /// fail-closed com carimbo monotônico emitido pelo enclave: se o registro
    /// falhar, a autorização é negada.
    ///
    /// ATENÇÃO: este método NÃO executa efeitos. A execução obrigatória
    /// é feita por `Executor::run`, que valida e consome `AuthorizedAction`.
    pub fn authorize(&self, action: &Action) -> Result<AuthorizedAction, Verdict> {
        let operation_digest = action.canonical_digest();
        let required_capability = action.operation.required_capability().cloned();

        let decision = if !self.limits.permits(action) {
            Err(Verdict::Denied {
                reason: "autonomy limit exceeded".into(),
            })
        } else if let Some(ref cap) = required_capability {
            if !self.capabilities.has(cap) {
                Err(Verdict::Denied {
                    reason: format!("missing required capability: {}", cap.0),
                })
            } else {
                self.evaluate_and_mint(action, operation_digest, required_capability.clone())
            }
        } else {
            self.evaluate_and_mint(action, operation_digest, required_capability.clone())
        };

        let digest_hex = match &decision {
            Ok(auth) => hex::encode(auth.operation_digest().0),
            Err(_) => action
                .canonical_digest()
                .map(|d| hex::encode(d.0))
                .unwrap_or_else(|_| "invalid-canonical".into()),
        };

        let event = serde_json::json!({
            "kind": "kernel.authorize",
            "operation": action.operation.kind_name(),
            "operation_digest": digest_hex,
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

    fn evaluate_and_mint(
        &self,
        action: &Action,
        operation_digest: Result<ContentHash, CanonicalError>,
        required_capability: Option<Capability>,
    ) -> Result<AuthorizedAction, Verdict> {
        let digest = operation_digest.map_err(|e| Verdict::Denied {
            reason: format!("canonical action digest failed closed: {e}"),
        })?;

        match self.gate.evaluate_strict(action) {
            Verdict::Allowed => {
                let mut verified_invariants: BTreeSet<ArkheInvariant> =
                    self.gate.required_invariants().clone();
                verified_invariants
                    .extend(applicable_invariants(&action.operation).iter().copied());
                Ok(AuthorizedAction::mint(
                    action.clone(),
                    self.capabilities.clone(),
                    digest,
                    verified_invariants,
                    required_capability,
                ))
            }
            Verdict::Denied { reason } => Err(Verdict::Denied { reason }),
            Verdict::NotEvaluated => Err(Verdict::Denied {
                reason: "verification not evaluated; fail-closed".into(),
            }),
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::evidence::generate_ed25519_keypair;
    use std::sync::Mutex;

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

    fn make_signed_write_action(seed: &[u8]) -> (Action, TrustStore) {
        let (pk, sk) = generate_ed25519_keypair();
        let content = b"kernel-write-payload".to_vec();
        let content_hash = ContentHash::blake3(&content);
        let record = WorkerExecutionRecord {
            record_hash: ContentHash::blake3(b"rec"),
            prev_hash: ContentHash::blake3(b"prev"),
            worker_id: DID("did:arkhe:worker-1".into()),
            intent_digest: ContentHash::blake3(b"intent"),
            execution_status: 0,
            output_payload_hash: content_hash,
            timestamp: 1_700_000_000,
        };
        let signed = SignedWorkerExecutionRecord::sign(
            record,
            SelfCheckResult::Pass,
            EpistemicClass::VerifiedProof,
            pk,
            &sk,
        )
        .unwrap();
        let action = Action::new(Operation::WriteFile(WriteFilePayload {
            path: "/tmp/file.txt".into(),
            content_hash,
            content,
            idempotency_key: ContentHash::blake3(seed),
            worker_record: signed,
            required_capability: Capability("write".into()),
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }));
        (action, TrustStore::from_ed25519_keys([pk]))
    }

    fn make_network_action() -> Action {
        Action::new(Operation::NetworkCall(NetworkCallPayload {
            endpoint: "https://api.arkhe.local/verify".into(),
            payload_hash: ContentHash::blake3(b"payload"),
            issued_epoch: 10,
            separation_tag: EpistemicEconomicTag {
                epistemic_evidence_ref: Some(EvidenceRef {
                    domain: "AKG:ATTEST:v1".into(),
                    digest: ContentHash::blake3(b"evidence"),
                }),
                epistemic_verified: true,
                substitutes_economic_bond_for_proof: false,
                treats_epistemic_proof_as_economic_security: false,
                validity_depends_on_compensation: false,
                auto_grants_economic_entitlement: false,
                context_environment: "linux-x86_64".into(),
            },
            required_capability: Capability("net".into()),
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }))
    }

    fn make_replicate_action() -> Action {
        Action::new(Operation::Replicate(ReplicatePayload {
            target_node: "node-2".into(),
            requested_capabilities: vec![Capability("write".into())],
            supervisor_attestation: None,
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }))
    }

    fn standard_gate(trust_store: TrustStore) -> FailClosedGate {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(TcbEpistemicVerifier));
        gate.register(Box::new(ConfinementVerifier::new(trust_store, 10, 2)));
        gate.register(Box::new(EpistemicEconomicVerifier::new("linux-x86_64")));
        gate.register(Box::new(AntiExpansionVerifier));
        gate
    }

    #[test]
    fn default_autonomy_limits_deny_consequential_operations() {
        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let (write_action, trust_store) = make_signed_write_action(b"deny-1");
        let kernel = ArkheKernel::with_evidential_client(
            standard_gate(trust_store),
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
            client,
        );

        for action in [write_action, make_network_action(), make_replicate_action()] {
            let verdict = kernel.authorize(&action);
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
        let kernel = ArkheKernel::with_evidential_client(
            standard_gate(TrustStore::new()),
            AutonomyLimits::default(),
            caps,
            client,
        );

        for op in [Operation::Test, Operation::ReadFile] {
            let action = Action::new(op);
            let auth = kernel
                .authorize(&action)
                .expect("non-consequential action should be authorized");
            assert_eq!(auth.action(), &action);
            assert_eq!(auth.operation_digest(), action.canonical_digest().unwrap());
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
        let denied_kernel = ArkheKernel::with_evidential_client(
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
        let unevaluated_kernel = ArkheKernel::with_evidential_client(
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
        let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
        let (write_action, trust_store) = make_signed_write_action(b"exec-1");
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        // Gate parcial sem cobertura de WriteFile deve falhar em modo fail-closed.
        let partial_kernel = ArkheKernel::new(
            FailClosedGate::new(),
            AutonomyLimits {
                policy: DefaultPolicy,
                allow_consequential: true,
            },
            caps.clone(),
            Arc::clone(&client),
        );
        assert!(partial_kernel.authorize(&write_action).is_err());

        let kernel = ArkheKernel::new(
            standard_gate(trust_store),
            limits,
            caps,
            Arc::clone(&client),
        );

        let auth = kernel
            .authorize(&write_action)
            .expect("explicitly enabled consequential operation should be authorized");
        assert_eq!(
            auth.operation_digest(),
            write_action.canonical_digest().unwrap()
        );
        for inv in applicable_invariants(&write_action.operation) {
            assert!(auth.verified_invariants().contains(inv));
        }

        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect, client);
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }

    #[test]
    fn kernel_strict_gate_denies_consequential_ops_with_only_default_verifiers() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(TcbEpistemicVerifier));
        gate.register(Box::new(AntiExpansionVerifier));
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        caps.grant(Capability("net".into()));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };
        let kernel = ArkheKernel::new(
            gate,
            limits,
            caps,
            arkhe_evidence_client::LocalDevSimulatorClient::new_arc(),
        );

        assert!(kernel.authorize(&Action::new(Operation::Test)).is_ok());
        assert!(kernel.authorize(&Action::new(Operation::ReadFile)).is_ok());

        let (write_action, _) = make_signed_write_action(b"missing-verifiers-1");
        for action in [write_action, make_network_action(), make_replicate_action()] {
            let verdict = kernel.authorize(&action);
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
