//! Gate fail-closed conectado ao registro tipado `ArkheInvariant` e `VerificationOutcome`.
//!
//! Cada domínio constitucional é validado por verificadores tipados dedicados,
//! sem stubs pass-through:
//! - `TcbEpistemicVerifier`: `INV-ARKHE-01`..`06`, `INV-ARKHE-16`
//! - `ConfinementVerifier`: `INV-ARKHE-07`..`10`
//! - `EpistemicEconomicVerifier`: `INV-ARKHE-11`..`13` (RFC-0003 / ADR-016)
//! - `GovernanceGateVerifier`: `INV-ARKHE-07`, `09`, `10`, `14`, `15`, `17`
//! - `AntiExpansionVerifier`: `INV-ARKHE-18`

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::autonomy::{Action, ActionContext, EpistemicClass, Operation, SelfCheckResult};
use crate::canonical;
use crate::contracts::ContentHash;
use crate::evidence::{verify_ed25519, TrustStore};
use crate::governance::{AuthorityOrigin, GovernanceVerifier};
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
        Operation::WriteFile(_) => &[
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
        Operation::NetworkCall(_) => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe11,
            ArkheInvariant::InvArkhe12,
            ArkheInvariant::InvArkhe13,
        ],
        Operation::ModelUpdate(_) => &[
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
        Operation::Replicate(_) => &[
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

/// Verificador tipado de TCB, fronteiras epistêmicas e prevalência determinística
/// (`INV-ARKHE-01`..`06`, `INV-ARKHE-16`).
pub struct TcbEpistemicVerifier;

impl TcbEpistemicVerifier {
    pub const COVERED: [ArkheInvariant; 7] = [
        ArkheInvariant::InvArkhe01,
        ArkheInvariant::InvArkhe02,
        ArkheInvariant::InvArkhe03,
        ArkheInvariant::InvArkhe04,
        ArkheInvariant::InvArkhe05,
        ArkheInvariant::InvArkhe06,
        ArkheInvariant::InvArkhe16,
    ];
}

impl Verifier for TcbEpistemicVerifier {
    fn name(&self) -> &str {
        "tcb-epistemic-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        // INV-ARKHE-01: somente o kernel determinístico possui autoridade de execução.
        if action.operation.authority_origin() != AuthorityOrigin::DeterministicKernel {
            return VerificationOutcome::Fail;
        }

        // INV-ARKHE-16: hard gates determinísticos nunca podem ser sobrepostos por confiança.
        if action.operation.confidence_override_requested() {
            return VerificationOutcome::Fail;
        }

        // INV-ARKHE-06: toda ação deve serializar canonicamente em AKG-CBOR-v1.
        if action.canonical_digest().is_err() {
            return VerificationOutcome::Fail;
        }

        match &action.operation {
            Operation::Test | Operation::ReadFile => VerificationOutcome::Pass,
            Operation::WriteFile(payload) => {
                // INV-ARKHE-04: capacidade explícita não vazia.
                if payload.required_capability.0.trim().is_empty() {
                    return VerificationOutcome::Fail;
                }
                // INV-ARKHE-05: observações brutas ou decisões políticas não substituem prova verificada.
                if payload.worker_record.evidence_class != EpistemicClass::VerifiedProof {
                    return VerificationOutcome::Fail;
                }
                // INV-ARKHE-06: caminho válido e hash BLAKE3 íntegro do conteúdo.
                if payload.path.trim().is_empty() {
                    return VerificationOutcome::Fail;
                }
                if ContentHash::blake3(&payload.content) != payload.content_hash {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::NetworkCall(payload) => {
                if payload.required_capability.0.trim().is_empty()
                    || payload.endpoint.trim().is_empty()
                {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::ModelUpdate(pkg) => {
                if pkg.required_capability.0.trim().is_empty() || pkg.description.trim().is_empty()
                {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::Replicate(_) => VerificationOutcome::Fail,
        }
    }
}

/// Verificador tipado de confinamento do kernel (`INV-ARKHE-07`..`10`):
/// - `INV-ARKHE-07`: proteção contra replay / idempotência no journal.
/// - `INV-ARKHE-08`: verificação de assinatura e `SelfCheckResult::Pass` no `WorkerExecutionRecord`.
/// - `INV-ARKHE-09`: vinculação criptográfica pacote-hash (`SHA-256`).
/// - `INV-ARKHE-10`: janela limitada de época / frescor temporal.
pub struct ConfinementVerifier {
    worker_trust_store: TrustStore,
    current_epoch: u64,
    max_epoch_window: u64,
    consumed_keys: Mutex<BTreeSet<ContentHash>>,
}

impl ConfinementVerifier {
    pub const COVERED: [ArkheInvariant; 4] = [
        ArkheInvariant::InvArkhe07,
        ArkheInvariant::InvArkhe08,
        ArkheInvariant::InvArkhe09,
        ArkheInvariant::InvArkhe10,
    ];

    pub fn new(worker_trust_store: TrustStore, current_epoch: u64, max_epoch_window: u64) -> Self {
        Self {
            worker_trust_store,
            current_epoch,
            max_epoch_window,
            consumed_keys: Mutex::new(BTreeSet::new()),
        }
    }

    fn is_epoch_fresh(&self, epoch: u64) -> bool {
        epoch <= self.current_epoch
            && self.current_epoch.saturating_sub(epoch) <= self.max_epoch_window
    }
}

impl Verifier for ConfinementVerifier {
    fn name(&self) -> &str {
        "kernel-confinement-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match &action.operation {
            Operation::Test | Operation::ReadFile => VerificationOutcome::Pass,
            Operation::WriteFile(payload) => {
                // INV-ARKHE-07: chave de idempotência não nula e ainda não consumida.
                if payload.idempotency_key.0 == [0u8; 32] {
                    return VerificationOutcome::Fail;
                }

                // INV-ARKHE-08: WorkerExecutionRecord assinado por chave confiável com SelfCheckResult::Pass.
                if payload.worker_record.self_check != SelfCheckResult::Pass {
                    return VerificationOutcome::Fail;
                }
                if payload.worker_record.record.execution_status != 0 {
                    return VerificationOutcome::Fail;
                }
                if !payload
                    .worker_record
                    .verify_signature(&self.worker_trust_store)
                {
                    return VerificationOutcome::Fail;
                }

                let Ok(mut consumed) = self.consumed_keys.lock() else {
                    return VerificationOutcome::Inconclusive;
                };
                if !consumed.insert(payload.idempotency_key) {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::NetworkCall(payload) => {
                // INV-ARKHE-10: época dentro da janela válida.
                if !self.is_epoch_fresh(payload.issued_epoch) {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::ModelUpdate(pkg) => {
                // INV-ARKHE-09: pacote deve corresponder ao hash SHA-256 declarado.
                let mut hasher = Sha256::new();
                hasher.update(&pkg.package_bytes);
                let computed: [u8; 32] = hasher.finalize().into();
                if computed != pkg.package_hash {
                    return VerificationOutcome::Fail;
                }

                // INV-ARKHE-10: todas as evidências precisam estar presentes e frescas na janela de época.
                if pkg.evidences.is_empty() {
                    return VerificationOutcome::Fail;
                }
                for ev in &pkg.evidences {
                    if !self.is_epoch_fresh(ev.epoch) {
                        return VerificationOutcome::Fail;
                    }
                }
                VerificationOutcome::Pass
            }
            Operation::Replicate(_) => VerificationOutcome::Fail,
        }
    }
}

/// Verificador tipado de separação epistêmico-econômica segundo RFC-0003 / ADR-016
/// (`INV-ARKHE-11`, `INV-ARKHE-12`, `INV-ARKHE-13`).
pub struct EpistemicEconomicVerifier {
    required_environment: String,
}

impl EpistemicEconomicVerifier {
    pub const COVERED: [ArkheInvariant; 3] = [
        ArkheInvariant::InvArkhe11,
        ArkheInvariant::InvArkhe12,
        ArkheInvariant::InvArkhe13,
    ];

    fn check_base_epistemic(ctx: &ActionContext) -> VerificationOutcome {
        // INV-ARKHE-01: autoridade determinística do kernel.
        if !ctx.deterministic_kernel_authority {
            return VerificationOutcome::Fail;
        }
        // INV-ARKHE-02: resultados estritamente discretos; proibido score em ponto flutuante.
        if ctx.uses_floating_point_score {
            return VerificationOutcome::Fail;
        }
        match ctx.verification_outcome {
            VerificationOutcome::Pass => {}
            VerificationOutcome::Fail => return VerificationOutcome::Fail,
            VerificationOutcome::Inconclusive => return VerificationOutcome::Inconclusive,
        }
        // INV-ARKHE-16: hard gates determinísticos prevalecem sobre confiança.
        if ctx.confidence_override_attempted {
            return VerificationOutcome::Fail;
        }
        VerificationOutcome::Pass
    }

    fn check_capability_isolation(ctx: &ActionContext) -> bool {
        // INV-ARKHE-04: capacidade explícita obrigatória; autoridade ambiente proibida.
        !ctx.ambient_authority
            && ctx
                .required_capability
                .as_deref()
                .is_some_and(|cap| !cap.trim().is_empty())
    }

    fn check_canonical_payload(ctx: &ActionContext) -> bool {
        // INV-ARKHE-06: codificação canônica AKG-CBOR-v1 e digest BLAKE3 correspondente.
        let (Some(payload), Some(expected)) = (&ctx.canonical_payload, ctx.payload_digest) else {
            return false;
        };
        if payload.is_empty() || expected.0 == [0u8; 32] {
            return false;
        }
        if canonical::decode(payload).is_err() {
            return false;
        }
        ContentHash::blake3(payload) == expected
    }

    fn check_journal_idempotency(ctx: &ActionContext) -> bool {
        // INV-ARKHE-07: identificador de idempotência presente e sem replay detectado.
        !ctx.journal_replay_detected
            && ctx
                .journal_idempotency_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty())
    }

    fn check_execution_record(ctx: &ActionContext) -> bool {
        // INV-ARKHE-08: WorkerExecutionRecord assinado com self-check aprovado.
        let Some(proof) = ctx.execution_record.as_ref() else {
            return false;
        };
        if !proof.self_check_passed || proof.record.execution_status != 0 {
            return false;
        }
        if proof.trusted_signers.is_empty() {
            return false;
        }
        let Some(msg) = proof.signing_message() else {
            return false;
        };
        verify_ed25519(
            &proof.signer_public_key,
            &msg,
            &proof.signature,
            &proof.trusted_signers,
        )
    }

    fn check_package_hash(ctx: &ActionContext) -> bool {
        // INV-ARKHE-09: vinculação criptográfica pacote -> SHA-256.
        let (Some(expected_hash), Some(bytes)) = (ctx.package_hash, ctx.package_bytes.as_deref())
        else {
            return false;
        };
        if bytes.is_empty() {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let computed: [u8; 32] = hasher.finalize().into();
        computed == expected_hash
    }

    fn check_epoch_freshness(ctx: &ActionContext) -> bool {
        // INV-ARKHE-10: época limitada e atualidade temporal.
        let Some(ep) = ctx.epoch_metadata else {
            return false;
        };
        ep.evidence_epoch <= ep.current_epoch
            && ep.current_epoch.saturating_sub(ep.evidence_epoch) <= ep.max_epoch_window
    }

    fn check_epistemic_economic_separation(ctx: &ActionContext) -> bool {
        // INV-ARKHE-11 e INV-ARKHE-12 (RFC-0003):
        // - EconomicBond não substitui prova epistêmica.
        // - Remuneração do verificador é independente da validade da verificação.
        let Some(ee) = ctx.epistemic_economic else {
            return false;
        };
        if ee.uses_economic_bond_as_epistemic_proof || !ee.has_epistemic_verification {
            return false;
        }
        if ee.validity_depends_on_compensation || ee.auto_grants_economic_entitlement {
            return false;
        }
        true
    }
}

impl Verifier for EpistemicEconomicVerifier {
    fn name(&self) -> &str {
        "epistemic-economic-separation-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match &action.operation {
            Operation::Replicate(_) => VerificationOutcome::Fail,
            Operation::Test | Operation::ReadFile => match action.context.as_ref() {
                Some(ctx) => Self::check_base_epistemic(ctx),
                None => VerificationOutcome::Pass,
            },
            Operation::WriteFile(_) => {
                // INV-ARKHE-03: operação consequencial sem contexto falha em modo fail-closed.
                let Some(ctx) = action.context.as_ref() else {
                    return VerificationOutcome::Fail;
                };
                match Self::check_base_epistemic(ctx) {
                    VerificationOutcome::Pass => {}
                    other => return other,
                }
                if !Self::check_capability_isolation(ctx) {
                    return VerificationOutcome::Fail;
                }
                // INV-ARKHE-05: observação bruta não substitui prova verificada.
                if ctx.observation_only || ctx.proof_digest.is_none_or(|d| d.0 == [0u8; 32]) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_canonical_payload(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_journal_idempotency(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_execution_record(ctx) {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::NetworkCall(_) => {
                let Some(ctx) = action.context.as_ref() else {
                    return VerificationOutcome::Fail;
                };
                match Self::check_base_epistemic(ctx) {
                    VerificationOutcome::Pass => {}
                    other => return other,
                }
                if !Self::check_capability_isolation(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_epoch_freshness(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_epistemic_economic_separation(ctx) {
                    return VerificationOutcome::Fail;
                }
                // INV-ARKHE-13: referência content-addressed estável e suficiência reavaliada.
                if ctx.evidence_ref.is_none_or(|r| r.0 == [0u8; 32]) || !ctx.sufficiency_reevaluated
                {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            Operation::ModelUpdate(_) => {
                let Some(ctx) = action.context.as_ref() else {
                    return VerificationOutcome::Fail;
                };
                match Self::check_base_epistemic(ctx) {
                    VerificationOutcome::Pass => {}
                    other => return other,
                }
                if !Self::check_capability_isolation(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_canonical_payload(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_journal_idempotency(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_package_hash(ctx) {
                    return VerificationOutcome::Fail;
                }
                if !Self::check_epoch_freshness(ctx) {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
        }
    }
}

/// Adaptador do `GovernanceVerifier` constitucional para o `FailClosedGate`.
pub struct GovernanceGateVerifier {
    governance: Arc<dyn GovernanceVerifier>,
}

impl GovernanceGateVerifier {
    pub fn new(governance: Arc<dyn GovernanceVerifier>) -> Self {
        Self { governance }
    }
}

impl Verifier for GovernanceGateVerifier {
    fn name(&self) -> &str {
        "governance-gate-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        self.governance.covered_invariants()
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match &action.operation {
            Operation::ModelUpdate(pkg) => self.governance.verify_model_update(pkg),
            Operation::Replicate(_) => VerificationOutcome::Fail,
            Operation::Test
            | Operation::ReadFile
            | Operation::WriteFile(_)
            | Operation::NetworkCall(_) => VerificationOutcome::Pass,
        }
    }
}

/// Verificador determinístico de contenção contra expansão autônoma (`INV-ARKHE-18`).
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
        if action
            .context
            .as_ref()
            .is_some_and(|ctx| ctx.autonomous_capability_expansion)
        {
            return VerificationOutcome::Fail;
        }
        match &action.operation {
            Operation::Replicate(_) => VerificationOutcome::Fail,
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

    pub fn required_invariants(&self) -> &BTreeSet<ArkheInvariant> {
        &self.required_invariants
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
    use crate::autonomy::{
        Action, EpistemicEconomicTag, NetworkCallPayload, Operation, ReplicatePayload,
        SignedWorkerExecutionRecord, WriteFilePayload,
    };
    use crate::capabilities::Capability;
    use crate::contracts::{WorkerExecutionRecord, DID};
    use crate::digest::EvidenceRef;
    use crate::evidence::generate_ed25519_keypair;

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

    fn make_valid_write_action(idempotency_seed: &[u8]) -> (Action, TrustStore) {
        let (pk, sk) = generate_ed25519_keypair();
        let content = b"verified-content".to_vec();
        let content_hash = ContentHash::blake3(&content);
        let record = WorkerExecutionRecord {
            record_hash: ContentHash::blake3(b"rec"),
            prev_hash: ContentHash::blake3(b"prev"),
            worker_id: DID("did:arkhe:worker-1".into()),
            intent_digest: ContentHash::blake3(b"intent"),
            execution_status: 0,
            output_payload_hash: content_hash,
            timestamp: 1000,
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
            path: "/tmp/out.txt".into(),
            content_hash,
            content,
            idempotency_key: ContentHash::blake3(idempotency_seed),
            worker_record: signed,
            required_capability: Capability("write".into()),
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }));
        (action, TrustStore::from_ed25519_keys([pk]))
    }

    fn make_replicate_action() -> Action {
        Action::new(Operation::Replicate(ReplicatePayload {
            target_node: "node-2".into(),
            requested_capabilities: vec![Capability("admin".into())],
            supervisor_attestation: None,
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }))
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
        let (action, _) = make_valid_write_action(b"k1");
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn kernel_verifiers_block_replicate_and_require_valid_write_context() {
        use crate::autonomy::ExecutionRecordProof;
        use crate::contracts::{to_vec_canonical, WorkerExecutionRecord, DID};
        use crate::evidence::{generate_ed25519_keypair, sign_ed25519};

        let mut gate = FailClosedGate::new();
        gate.register(Box::new(TcbEpistemicVerifier));
        gate.register(Box::new(ConfinementVerifier::new(trust_store, 10, 2)));
        gate.register(Box::new(EpistemicEconomicVerifier::new("linux-x86_64")));
        gate.register(Box::new(AntiExpansionVerifier));

        // WriteFile sem contexto deve falhar em modo fail-closed.
        assert!(matches!(
            gate.evaluate_strict(&Action::new(Operation::WriteFile)),
            Verdict::Denied { .. }
        ));

        // WriteFile com contexto completo e assinado deve passar.
        let (pk, sk) = generate_ed25519_keypair();
        let record = WorkerExecutionRecord {
            record_hash: ContentHash::blake3(b"rec-1"),
            prev_hash: ContentHash::blake3(b"prev-0"),
            worker_id: DID("did:arkhe:worker-1".into()),
            intent_digest: ContentHash::blake3(b"intent-1"),
            execution_status: 0,
            output_payload_hash: ContentHash::blake3(b"out-1"),
            timestamp: 1_790_000_000,
        };
        let mut proof = ExecutionRecordProof {
            record,
            self_check_passed: true,
            signature: [0u8; 64],
            signer_public_key: pk,
            trusted_signers: vec![pk.to_vec()],
        };
        let sig = sign_ed25519(&sk, &proof.signing_message().unwrap()).unwrap();
        proof.signature = sig;

        let canonical_payload = to_vec_canonical(&"write-payload").unwrap();
        let payload_digest = ContentHash::blake3(&canonical_payload);
        let ctx = ActionContext {
            required_capability: Some("write".into()),
            proof_digest: Some(ContentHash::blake3(b"verified-proof")),
            canonical_payload: Some(canonical_payload),
            payload_digest: Some(payload_digest),
            journal_idempotency_id: Some("op-write-1".into()),
            execution_record: Some(proof),
            ..ActionContext::default()
        };

        assert_eq!(
            gate.evaluate_strict(&Action::with_context(Operation::WriteFile, ctx)),
            Verdict::Allowed
        );
        assert!(matches!(
            gate.evaluate_strict(&write_action),
            Verdict::Denied { .. }
        ));
        assert!(matches!(
            gate.evaluate_strict(&make_replicate_action()),
            Verdict::Denied { .. }
        ));

        let valid_net = Action::new(Operation::NetworkCall(NetworkCallPayload {
            endpoint: "https://verifier.arkhe.local/check".into(),
            payload_hash: ContentHash::blake3(b"req"),
            issued_epoch: 10,
            separation_tag: EpistemicEconomicTag {
                epistemic_evidence_ref: Some(EvidenceRef {
                    domain: "AKG:ATTEST:v1".into(),
                    digest: ContentHash::blake3(b"ev"),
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
        }));
        assert_eq!(gate.evaluate_strict(&valid_net), Verdict::Allowed);
    }
}
