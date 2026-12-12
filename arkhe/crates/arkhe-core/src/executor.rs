//! Executor obrigatório com tokens `AuthorizedAction` portadores de prova
//! vinculados ao digest canônico da operação, checklist de invariantes e capacidade.

use std::collections::BTreeSet;
use std::sync::Arc;

use arkhe_wormgraph::{current_unix_timestamp, EvidentialLogClient, UnixEvidentialClient};

use crate::autonomy::{Action, Operation};
use crate::capabilities::{Capability, CapabilityNamespace};
use crate::contracts::ContentHash;
use crate::enforcement::applicable_invariants;
use crate::registry::ArkheInvariant;

/// Separador de domínio para vínculo criptográfico do token [`AuthorizedAction`].
const DOMAIN_AUTH_TOKEN: &[u8] = b"AKG:AUTH-TOKEN:v1\0";

/// Token de autorização portador de prova emitido exclusivamente por [`crate::ArkheKernel::authorize`].
///
/// Os campos são selados com `pub(crate)` para impedir construção externa:
///
/// ```compile_fail
/// use arkhe_core::{Action, AuthorizedAction, CapabilityNamespace, ContentHash, Operation};
/// use std::collections::BTreeSet;
///
/// let _forged = AuthorizedAction {
///     action: Action::new(Operation::Test),
///     capabilities: CapabilityNamespace::new(),
///     operation_digest: ContentHash([0u8; 32]),
///     verified_invariants: BTreeSet::new(),
///     required_capability: None,
///     proof_mac: ContentHash([0u8; 32]),
/// };
/// ```
#[derive(Debug, Clone)]
pub struct AuthorizedAction {
    pub(crate) action: Action,
    pub(crate) capabilities: CapabilityNamespace,
    pub(crate) operation_digest: ContentHash,
    pub(crate) verified_invariants: BTreeSet<ArkheInvariant>,
    pub(crate) required_capability: Option<Capability>,
    pub(crate) proof_mac: ContentHash,
}

impl AuthorizedAction {
    pub(crate) fn mint(
        action: Action,
        capabilities: CapabilityNamespace,
        operation_digest: ContentHash,
        verified_invariants: BTreeSet<ArkheInvariant>,
        required_capability: Option<Capability>,
    ) -> Self {
        let proof_mac = Self::compute_proof_mac(
            &operation_digest,
            &verified_invariants,
            required_capability.as_ref(),
        );
        Self {
            action,
            capabilities,
            operation_digest,
            verified_invariants,
            required_capability,
            proof_mac,
        }
    }

    pub(crate) fn compute_proof_mac(
        operation_digest: &ContentHash,
        verified_invariants: &BTreeSet<ArkheInvariant>,
        required_capability: Option<&Capability>,
    ) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_AUTH_TOKEN);
        hasher.update(&operation_digest.0);
        hasher.update(&(verified_invariants.len() as u64).to_le_bytes());
        for inv in verified_invariants {
            let id = inv.id().as_bytes();
            hasher.update(&(id.len() as u64).to_le_bytes());
            hasher.update(id);
        }
        match required_capability {
            Some(cap) => {
                hasher.update(&[1u8]);
                hasher.update(&(cap.0.len() as u64).to_le_bytes());
                hasher.update(cap.0.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        ContentHash(*hasher.finalize().as_bytes())
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    pub fn capabilities(&self) -> &CapabilityNamespace {
        &self.capabilities
    }

    pub fn operation_digest(&self) -> ContentHash {
        self.operation_digest
    }

    pub fn verified_invariants(&self) -> &BTreeSet<ArkheInvariant> {
        &self.verified_invariants
    }

    pub fn required_capability(&self) -> Option<&Capability> {
        self.required_capability.as_ref()
    }

    /// Verifica integralmente o vínculo do token antes de aplicar efeitos:
    /// 1. Digest canônico (`AKG-CBOR-v1` + `BLAKE3`) da operação corresponde a `operation_digest`.
    /// 2. Todos os `applicable_invariants(&action.operation)` constam em `verified_invariants`.
    /// 3. Se a operação declara `required_capability`, ela coincide exatamente com `required`.
    /// 4. A capacidade `required` foi explicitamente concedida em `capabilities`.
    /// 5. O `proof_mac` coincide com o cálculo determinístico sobre os campos do token.
    pub fn verify_binding(&self, required: &Capability) -> Result<(), String> {
        let recomputed_digest = self
            .action
            .canonical_digest()
            .map_err(|e| format!("failed to canonicalize action digest: {e}"))?;
        if recomputed_digest != self.operation_digest {
            return Err("authorized action digest mismatch".into());
        }

        for inv in applicable_invariants(&self.action.operation) {
            if !self.verified_invariants.contains(inv) {
                return Err(format!(
                    "authorized action missing verified invariant {}",
                    inv.id()
                ));
            }
        }

        if let Some(ref op_cap) = self.required_capability {
            if op_cap != required {
                return Err(format!(
                    "capability binding mismatch: token bound to {}, executor requested {}",
                    op_cap.0, required.0
                ));
            }
        }

        if !self.capabilities.has(required) {
            return Err(format!("capability {} not granted", required.0));
        }

        let expected_mac = Self::compute_proof_mac(
            &self.operation_digest,
            &self.verified_invariants,
            self.required_capability.as_ref(),
        );
        if expected_mac != self.proof_mac {
            return Err("authorized action proof binding invalid".into());
        }

        Ok(())
    }
}

/// Efeito real de uma ação. Implementações concretas fazem I/O.
pub trait Effect: Send + Sync {
    fn apply(&self, action: &Action) -> Result<(), String>;
}

/// Gancho de aprovação de governança pré-execução para ações sensíveis (ex.: `Operation::ModelUpdate`).
pub type GovernanceApprovalHook = Arc<dyn Fn(&Action) -> bool + Send + Sync>;

pub struct Executor<E: Effect> {
    effect: E,
    evidential_client: Arc<dyn EvidentialLogClient>,
    governance_hook: Option<GovernanceApprovalHook>,
}

impl<E: Effect> Executor<E> {
    pub fn new(effect: E) -> Self {
        Self::with_evidential_client(effect, UnixEvidentialClient::from_env())
    }

    pub fn with_evidential_client(
        effect: E,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            effect,
            evidential_client,
            governance_hook: None,
        }
    }

    /// Configura o predicado de governança pré-execução exigido para aprovar `Operation::ModelUpdate`.
    pub fn with_governance_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(&Action) -> bool + Send + Sync + 'static,
    {
        self.governance_hook = Some(Arc::new(hook));
        self
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Executa uma ação autorizada. Exige o token `AuthorizedAction` portador de prova,
    /// valida o vínculo criptográfico com a operação e a capacidade exigida, verifica o
    /// gancho de aprovação de governança para `Operation::ModelUpdate`, e registra
    /// intenção + resultado no daemon evidencial isolado em modo fail-closed.
    pub fn run(&self, auth: AuthorizedAction, required: &Capability) -> Result<(), String> {
        if let Err(err) = auth.verify_binding(required) {
            if !auth.capabilities.has(required) {
                let denial_payload = serde_json::to_vec(&serde_json::json!({
                    "kind": "executor.capability_denied",
                    "operation": auth.action.operation.kind_name(),
                    "operation_digest": hex::encode(auth.operation_digest.0),
                    "required_capability": required.0,
                }))
                .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
                let ts = current_unix_timestamp()
                    .map_err(|e| format!("evidential clock failed closed: {e}"))?;
                self.evidential_client
                    .append(denial_payload, ts)
                    .map_err(|e| {
                        format!("evidential log failed closed on capability denial: {e}")
                    })?;
            }
            return Err(err);
        }

        if matches!(auth.action.operation, Operation::ModelUpdate(_)) {
            let approved = self
                .governance_hook
                .as_ref()
                .map(|hook| hook(&auth.action))
                .unwrap_or(false);
            if !approved {
                return Err(
                    "model update denied: governance approval hook required and must approve"
                        .into(),
                );
            }
        }

        let intent_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.intent",
            "operation": auth.action.operation.kind_name(),
            "operation_digest": hex::encode(auth.operation_digest.0),
            "verified_invariants": auth.verified_invariants.len(),
            "required_capability": required.0,
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        let intent_ts =
            current_unix_timestamp().map_err(|e| format!("evidential clock failed closed: {e}"))?;
        self.evidential_client
            .append(intent_payload, intent_ts)
            .map_err(|e| format!("evidential log failed closed before execution: {e}"))?;

        let result = self.effect.apply(&auth.action);

        let completion_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.completed",
            "operation": auth.action.operation.kind_name(),
            "operation_digest": hex::encode(auth.operation_digest.0),
            "ok": result.is_ok(),
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        let completion_ts =
            current_unix_timestamp().map_err(|e| format!("evidential clock failed closed: {e}"))?;
        self.evidential_client
            .append(completion_payload, completion_ts)
            .map_err(|e| format!("evidential log failed closed after execution: {e}"))?;

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::{Action, Operation};
    use std::sync::Mutex;

    struct RecordingEffect {
        calls: Mutex<Vec<Operation>>,
    }

    impl Effect for RecordingEffect {
        fn apply(&self, action: &Action) -> Result<(), String> {
            self.calls.lock().unwrap().push(action.operation.clone());
            Ok(())
        }
    }

    fn mint_test_token(
        caps: CapabilityNamespace,
        required_cap: Option<Capability>,
    ) -> AuthorizedAction {
        let action = Action::new(Operation::Test);
        let digest = action.canonical_digest().unwrap();
        let invariants: BTreeSet<ArkheInvariant> = applicable_invariants(&action.operation)
            .iter()
            .copied()
            .collect();
        AuthorizedAction::mint(action, caps, digest, invariants, required_cap)
    }

    #[test]
    fn executor_requires_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, Arc::clone(&client));
        let auth = mint_test_token(CapabilityNamespace::new(), None);
        let required = Capability("write".into());
        assert!(executor.run(auth, &required).is_err());

        let records = client.all_records().expect("all_records");
        assert_eq!(records.len(), 1);
        let event: serde_json::Value =
            serde_json::from_slice(&records[0].payload).expect("valid json payload");
        assert_eq!(event["kind"], "executor.capability_denied");
        assert_eq!(event["required_capability"], "write");
    }

    #[test]
    fn executor_runs_with_valid_proof_token_and_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, client);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("test".into()));
        let auth = mint_test_token(caps, Some(Capability("test".into())));
        assert!(executor.run(auth, &Capability("test".into())).is_ok());
    }

    #[test]
    fn executor_rejects_tampered_digest_or_mismatched_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, client);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("test".into()));
        caps.grant(Capability("other".into()));

        let mut tampered = mint_test_token(caps.clone(), Some(Capability("test".into())));
        tampered.operation_digest.0[0] ^= 0xFF;
        assert!(executor.run(tampered, &Capability("test".into())).is_err());

        let mismatched = mint_test_token(caps, Some(Capability("test".into())));
        assert!(executor
            .run(mismatched, &Capability("other".into()))
            .is_err());
    }

    fn mint_model_update_token(caps: CapabilityNamespace) -> AuthorizedAction {
        use crate::governance::{
            AuthorityOrigin, ConstitutionalEnvelope, GuardrailPolicyDelta, RsiUpdatePackage,
        };

        let required_invariants = BTreeSet::from([
            ArkheInvariant::InvArkhe14,
            ArkheInvariant::InvArkhe15,
            ArkheInvariant::InvArkhe17,
        ]);
        let pkg = RsiUpdatePackage {
            changes_weights: true,
            changes_constitution: false,
            description: "executor-test-update".into(),
            package_hash: [1u8; 32],
            package_bytes: b"weights".to_vec(),
            evidences: vec![],
            guardrail_delta: GuardrailPolicyDelta::preserved(required_invariants, 2),
            envelope: ConstitutionalEnvelope {
                max_weight_delta_bps: 500,
                observed_weight_delta_bps: 100,
                allowed_capability_scope: BTreeSet::from(["model_update".into()]),
                requested_capability_scope: BTreeSet::from(["model_update".into()]),
                within_constitutional_bounds: true,
            },
            required_capability: Capability("model_update".into()),
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        };
        let action = Action::new(Operation::ModelUpdate(pkg));
        let digest = action.canonical_digest().unwrap();
        let invariants: BTreeSet<ArkheInvariant> = applicable_invariants(&action.operation)
            .iter()
            .copied()
            .collect();
        AuthorizedAction::mint(
            action,
            caps,
            digest,
            invariants,
            Some(Capability("model_update".into())),
        )
    }

    #[test]
    fn executor_denies_model_update_without_governance_approval() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = mint_model_update_token(caps);
        let err = executor
            .run(auth, &Capability("model_update".into()))
            .expect_err("ModelUpdate must be denied without governance approval hook");
        assert!(err.contains("governance approval"));
    }

    #[test]
    fn executor_denies_model_update_when_governance_hook_rejects() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect).with_governance_hook(|_| false);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = mint_model_update_token(caps);
        assert!(executor
            .run(auth, &Capability("model_update".into()))
            .is_err());
    }

    #[test]
    fn executor_allows_model_update_when_governance_hook_approves() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, client)
            .with_governance_hook(|a| matches!(a.operation, Operation::ModelUpdate(_)));
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = mint_model_update_token(caps);
        assert!(executor
            .run(auth, &Capability("model_update".into()))
            .is_ok());
    }
}
