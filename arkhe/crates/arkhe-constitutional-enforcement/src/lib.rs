//! Adaptador transitório depreciado de aplicação constitucional fail-closed dos 18 invariantes
//! (`INV-ARKHE-01` a `INV-ARKHE-18`) para o workspace `quadratic-agi/arkhe`.
//!
//! # Escopo e Plano de Depreciação
//!
//! Este crate é uma **fachada adaptadora transitória e depreciada** registrada em
//! `architecture-registry.toml` sob `[domain_crates.arkhe-constitutional-enforcement]`
//! (`sunset_milestone = "milestone-remove-quadratic-agi-enforcement-adapter"`).
//!
//! - Os tipos normativos `ArkheInvariant`, `VerificationOutcome`, `InvariantDomain`,
//!   `EnforcementLayer` e `InvariantMetadata` são re-exportados diretamente de
//!   `arkhe_core::invariants` (sem cópias locais).
//! - O mapeamento `applicable_invariants` delega diretamente a
//!   `arkhe_core::enforcement::applicable_invariants`.
//! - Novas regras constitucionais NÃO devem ser adicionadas aqui; toda nova lógica de
//!   invariantes deve ser roteada para `arkhe-chain/kernel/arkhe-core` e
//!   `arkhe-chain/kernel/arkhe-kernel`.
//! - A remoção completa deste adaptador e a migração da suíte
//!   `integration-tests/tests/security_properties.rs` para `arkhe-kernel` estão
//!   rastreadas para o marco `milestone-remove-quadratic-agi-enforcement-adapter`.

#![deprecated(
    note = "Temporary domain adapter delegating constitutional invariants to canonical arkhe-core. Tracked for removal in milestone-remove-quadratic-agi-enforcement-adapter; route all new invariant logic to arkhe-chain/kernel/arkhe-core and arkhe-chain/kernel/arkhe-kernel."
)]
#![allow(deprecated)]

pub mod autonomy;
pub mod canonical;
pub mod capabilities;
pub mod contracts;
pub mod digest;
pub mod enforcement;
pub mod evidence;
pub mod executor;
pub mod governance;
pub mod registry;
pub mod rsi;

pub use autonomy::{
    Action, AutonomyLimits, DefaultPolicy, EpistemicClass, EpistemicEconomicTag,
    NetworkCallPayload, Operation, Policy, ReplicatePayload, SelfCheckResult,
    SignedWorkerExecutionRecord, WriteFilePayload, DOMAIN_ACTION, DOMAIN_WER_SIG,
};
pub use capabilities::{Capability, CapabilityNamespace};
pub use contracts::{CanonicalError, ContentHash, WorkerExecutionRecord, DID};
pub use digest::{canonical_digest, domain_digest, DigestError, EvidenceRef};
pub use enforcement::{
    applicable_invariants, AntiExpansionVerifier, ConfinementVerifier, EpistemicEconomicVerifier,
    FailClosedGate, GovernanceGateVerifier, TcbEpistemicVerifier, Verdict, Verifier,
};
pub use evidence::{
    generate_ed25519_keypair, sign_ed25519, signature_message, verify_ed25519, EvidenceError,
    TrustStore, ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN, ED25519_SIGNATURE_LEN,
};
pub use executor::{AuthorizedAction, Effect, Executor, GovernanceApprovalHook};
pub use governance::{
    AuthorityOrigin, ConstitutionalEnvelope, GovernanceVerifier, GuardrailPolicyDelta,
    RsiUpdatePackage, RsiValidationEvidence,
};
pub use registry::{
    ArkheInvariant, ArkheInvariantL10nExt, EnforcementLayer, InvariantDomain, InvariantMetadata,
    VerificationOutcome,
};
pub use rsi::{
    RsiMitigations, Update, ValidationEvidence, MAX_EPOCH_WINDOW, MIN_CONSTITUTIONAL_QUORUM,
};

use std::collections::BTreeSet;
use std::sync::Arc;

use arkhe_evidence_client::EvidentialLogClient;

/// Kernel adaptador fail-closed conectado ao [`FailClosedGate`] e a um cliente remoto
/// [`EvidentialLogClient`] para validação local dos 18 invariantes em `quadratic-agi`.
///
/// Crates operacionais não têm acesso direto ao servidor do daemon nem a `EvidenceChain`
/// em tempo de compilação:
///
/// ```compile_fail
/// use arkhe_evidence_service::TeeEvidentialService;
/// ```
///
/// ```compile_fail
/// use arkhe_evidence_client::EvidenceChain;
/// ```
pub struct ConstitutionalKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

/// Alias de compatibilidade para facilitar a reconexão da suíte de segurança em `quadratic-agi`.
pub type ArkheKernel<P = DefaultPolicy> = ConstitutionalKernel<P>;

impl<P: Policy> ConstitutionalKernel<P> {
    /// Cria o kernel adaptador exigindo explicitamente um cliente remoto compartilhado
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
    /// [`AuthorizedAction`] portador de prova vinculado ao digest canônico e aos invariantes verificados.
    ///
    /// Registra cada decisão de autorização no serviço evidencial remoto em modo
    /// fail-closed com carimbo monotônico emitido pelo enclave: se o registro
    /// falhar, a autorização é negada.
    ///
    /// ATENÇÃO: este método NÃO executa efeitos. A execução obrigatória
    /// é feita por [`Executor::run`], que valida e consome [`AuthorizedAction`].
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
mod tests {
    use super::*;
    use arkhe_core::Digest32;
    use arkhe_evidence_client::{FailClosedErrorClient, LocalDevSimulatorClient};

    #[test]
    fn content_hash_roundtrips_with_canonical_digest32() {
        let d = Digest32::blake3(b"arkhe:adapter:v1\0", b"payload");
        let ch = ContentHash::from(d);
        assert_eq!(Digest32::from(ch), d);
    }

    #[test]
    fn kernel_fails_closed_without_verifiers_or_evidential_service() {
        let client = LocalDevSimulatorClient::new_arc();
        let kernel = ConstitutionalKernel::new(
            FailClosedGate::new(),
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
            client,
        );
        assert!(matches!(
            kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { .. })
        ));

        let mut gate = FailClosedGate::new();
        gate.register(Box::new(TcbEpistemicVerifier));
        let failing_kernel = ConstitutionalKernel::new(
            gate,
            AutonomyLimits::default(),
            CapabilityNamespace::new(),
            Arc::new(FailClosedErrorClient::new("offline")),
        );
        assert!(matches!(
            failing_kernel.authorize(&Action::new(Operation::Test)),
            Err(Verdict::Denied { .. })
        ));
    }
}
