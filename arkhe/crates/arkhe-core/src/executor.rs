//! Executor obrigatório com tokens `AuthorizedAction` portadores de prova
//! vinculados ao digest canônico da operação, checklist de invariantes e capacidade.

use std::collections::BTreeSet;
use std::sync::Arc;

use arkhe_wormgraph::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, AnchorPolicy, EvidentialLogClient,
    FailClosedErrorClient,
};

use crate::autonomy::{Action, DefaultPolicy, Policy};
use crate::capabilities::{Capability, CapabilityNamespace};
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
    pub(crate) verified_invariants: BTreeSet<ArkheInvariant>,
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

    /// Retorna o conjunto de invariantes verificados que respaldam esta autorização.
    pub fn verified_invariants(&self) -> &BTreeSet<ArkheInvariant> {
        &self.verified_invariants
    }
}

/// Efeito real de uma ação. Implementações concretas fazem I/O.
pub trait Effect: Send + Sync {
    fn apply(&self, action: &Action) -> Result<(), String>;
}

pub struct Executor<E: Effect> {
    effect: E,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

impl<E: Effect> Executor<E> {
    pub fn new(effect: E) -> Self {
        Self::with_anchor_policy(effect, AnchorPolicy::default())
    }

    pub fn with_anchor_policy(effect: E, anchor_policy: AnchorPolicy) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client(anchor_policy)
            .unwrap_or_else(|e| Arc::new(FailClosedErrorClient::new(e.to_string())));
        Self::with_evidential_client(effect, evidential_client)
    }

    pub fn with_evidential_client(
        effect: E,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            effect,
            evidential_client,
        }
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Executa uma ação autorizada. Exige o token `AuthorizedAction` com cobertura
    /// verificada dos invariantes aplicáveis e registra intenção + resultado no
    /// daemon evidencial isolado em modo fail-closed (nenhum efeito é aplicado se
    /// a validação ou o registro evidencial falhar).
    pub fn run(&self, auth: AuthorizedAction, required: &Capability) -> Result<(), String> {
        auth.verify_binding(required)?;

        if DefaultPolicy.is_consequential(&auth.action.operation) {
            let missing: Vec<&str> = applicable_invariants(&auth.action.operation)
                .iter()
                .filter(|inv| !auth.verified_invariants.contains(inv))
                .map(|inv| inv.id())
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "missing verified invariants for consequential operation {:?}: {}",
                    auth.action.operation,
                    missing.join(", ")
                ));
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

        self.evidential_client
            .append(intent_payload, current_unix_timestamp())
            .map_err(|e| format!("evidential log failed closed before execution: {e}"))?;

        let result = self.effect.apply(&auth.action);

        let completion_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.completed",
            "operation": auth.action.operation.kind_name(),
            "operation_digest": hex::encode(auth.operation_digest.0),
            "ok": result.is_ok(),
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        self.evidential_client
            .append(completion_payload, current_unix_timestamp())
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
        let executor = Executor::new(effect);
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: CapabilityNamespace::new(),
            verified_invariants: applicable_invariants(&Operation::WriteFile)
                .iter()
                .copied()
                .collect(),
        };
        let required = Capability("write".into());
        assert!(executor.run(auth, &required).is_err());
    }

    #[test]
    fn executor_requires_verified_invariants_for_consequential_ops() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: caps,
            verified_invariants: BTreeSet::new(),
        };
        let err = executor
            .run(auth, &Capability("write".into()))
            .expect_err("consequential operation without verified invariants must fail closed");
        assert!(err.contains("missing verified invariants"));
    }

    #[test]
    fn executor_runs_with_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: caps,
            verified_invariants: applicable_invariants(&Operation::WriteFile)
                .iter()
                .copied()
                .collect(),
        };
        let executor = Executor::new(effect);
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
}
