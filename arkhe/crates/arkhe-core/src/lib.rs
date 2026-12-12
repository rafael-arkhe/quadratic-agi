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
    applicable_invariants, AntiExpansionVerifier, ConfinementVerifier, EpistemicEconomicVerifier,
    FailClosedGate, GovernanceGateVerifier, TcbEpistemicVerifier, Verdict, Verifier,
};
pub use evidence::{EvidenceVerifier, TrustStore, VerifiedRfc0002Record};
pub use executor::{AuthorizedAction, Effect, Executor};
pub use governance::{
    AuthorityOrigin, ConstitutionalEnvelope, GovernanceVerifier, GuardrailPolicyDelta,
    RsiUpdatePackage, RsiValidationEvidence,
};
pub use registry::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

use std::collections::BTreeSet;
use std::sync::Arc;

use arkhe_wormgraph::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, AnchorPolicy, EvidentialLogClient,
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
        Self::with_anchor_policy(gate, limits, capabilities, AnchorPolicy::default())
    }

    pub fn with_anchor_policy(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
        anchor_policy: AnchorPolicy,
    ) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client(anchor_policy)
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

    /// Autoriza uma ação executando sempre `evaluate_strict` e emitindo um token
    /// `AuthorizedAction` portador de prova vinculado ao digest canônico e aos invariantes verificados.
    ///
    /// Registra cada decisão de autorização no daemon evidencial isolado em modo
    /// fail-closed: se o registro falhar, a autorização é negada.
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
            .append(payload, current_unix_timestamp())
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
        let (write_action, trust_store) = make_signed_write_action(b"deny-1");
        let kernel = ArkheKernel::new(
            standard_gate(trust_store),
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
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
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("read".into()));
        let kernel = ArkheKernel::new(
            standard_gate(TrustStore::new()),
            AutonomyLimits::default(),
            caps,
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

    #[test]
    fn kernel_authorizes_consequential_when_explicitly_enabled_and_executes() {
        use crate::contracts::{to_vec_canonical, WorkerExecutionRecord, DID};
        use crate::evidence::{generate_ed25519_keypair, sign_ed25519};

        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let limits = AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        };

        // Gate parcial sem cobertura de WriteFile deve falhar em modo fail-closed.
        let partial_kernel = ArkheKernel::new(allowing_gate(), limits, caps.clone());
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
        let executor = Executor::new(effect);
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }
}
