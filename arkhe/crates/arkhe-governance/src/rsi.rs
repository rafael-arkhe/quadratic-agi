//! Mitigações de RSI com verificação de assinatura, quórum constitucional,
//! vínculo ao pacote, proteção contra replay, preservação de guardrails (`INV-ARKHE-15`)
//! e limites do envelope constitucional (`INV-ARKHE-17`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use arkhe_core::autonomy::{Action, Operation, RsiEvidencePayload, RsiUpdateSpec};
use arkhe_core::enforcement::Verifier;
use arkhe_core::registry::{ArkheInvariant, VerificationOutcome};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Janela máxima de validade de época para evidências de validação RSI.
pub const MAX_EPOCH_WINDOW: u64 = 2;

/// Quórum mínimo absoluto para atualizações que modificam a constituição (`INV-ARKHE-14`, `INV-ARKHE-15`).
pub const MIN_CONSTITUTIONAL_QUORUM: usize = 2;

#[derive(Debug, Clone)]
pub struct Update {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
    /// Indica tentativa de enfraquecer guardrails ativos (`INV-ARKHE-15`).
    pub weakens_guardrails: bool,
    /// Novo quórum constitucional proposto, se houver (`INV-ARKHE-15`).
    pub proposed_quorum: Option<usize>,
    /// Indica que a atualização excede os limites do envelope constitucional (`INV-ARKHE-17`).
    pub exceeds_constitutional_envelope: bool,
}

impl From<&RsiUpdateSpec> for Update {
    fn from(spec: &RsiUpdateSpec) -> Self {
        Self {
            changes_weights: spec.changes_weights,
            changes_constitution: spec.changes_constitution,
            description: spec.description.clone(),
            package_hash: spec.package_hash,
            weakens_guardrails: spec.weakens_guardrails,
            proposed_quorum: spec.proposed_quorum,
            exceeds_constitutional_envelope: spec.exceeds_constitutional_envelope,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidationEvidence {
    pub update_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub verifier_signature: [u8; 64],
    pub verifier_public_key: [u8; 32],
    pub epoch: u64,
    pub approved: bool,
}

impl From<&RsiEvidencePayload> for ValidationEvidence {
    fn from(ev: &RsiEvidencePayload) -> Self {
        Self {
            update_hash: ev.update_hash,
            report_hash: ev.report_hash,
            verifier_signature: ev.verifier_signature,
            verifier_public_key: ev.verifier_public_key,
            epoch: ev.epoch,
            approved: ev.approved,
        }
    }
}

pub struct RsiMitigations {
    pub current_epoch: u64,
    pub constitutional_quorum: usize,
    authorized_verifiers: Vec<VerifyingKey>,
    consumed_evidence: Mutex<BTreeMap<[u8; 32], u64>>,
}

impl RsiMitigations {
    pub const COVERED_INVARIANTS: [ArkheInvariant; 6] = [
        ArkheInvariant::InvArkhe07,
        ArkheInvariant::InvArkhe09,
        ArkheInvariant::InvArkhe10,
        ArkheInvariant::InvArkhe14,
        ArkheInvariant::InvArkhe15,
        ArkheInvariant::InvArkhe17,
    ];

    pub fn new(current_epoch: u64) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: MIN_CONSTITUTIONAL_QUORUM,
            authorized_verifiers: Vec::new(),
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_constitutional_quorum(current_epoch: u64, quorum: usize) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            authorized_verifiers: Vec::new(),
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    /// Constrói `RsiMitigations` com lista explícita de verificadores autorizados
    /// para uso direto como [`GovernanceVerifier`] no [`arkhe_core::ArkheKernel`].
    pub fn with_authorized_verifiers(
        current_epoch: u64,
        quorum: usize,
        authorized_verifiers: Vec<VerifyingKey>,
    ) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            authorized_verifiers,
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    pub const fn covered_invariants() -> &'static [ArkheInvariant] {
        &Self::COVERED_INVARIANTS
    }

    pub fn hash_update(update: &Update) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([u8::from(update.changes_weights)]);
        hasher.update([u8::from(update.changes_constitution)]);
        let desc = update.description.as_bytes();
        hasher.update((desc.len() as u64).to_le_bytes());
        hasher.update(desc);
        hasher.update(update.package_hash);
        hasher.update([u8::from(update.weakens_guardrails)]);
        match update.proposed_quorum {
            Some(q) => {
                hasher.update([1u8]);
                hasher.update((q as u64).to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update([u8::from(update.exceeds_constitutional_envelope)]);
        hasher.finalize().into()
    }

    /// Calcula o digest único de uma evidência para rastreamento anti-replay.
    pub fn evidence_digest(ev: &ValidationEvidence) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe:rsi:evidence:v1");
        hasher.update(ev.update_hash);
        hasher.update(ev.report_hash);
        hasher.update(ev.verifier_public_key);
        hasher.update(ev.verifier_signature);
        hasher.update(ev.epoch.to_le_bytes());
        hasher.update([u8::from(ev.approved)]);
        hasher.finalize().into()
    }

    /// Verifica `INV-ARKHE-15`: nenhum reparo ou emenda pode atenuar guardrails ou reduzir quórum.
    pub fn verify_guardrail_non_weakening(delta: &GuardrailPolicyDelta) -> bool {
        if delta.weakens_rejecting_guardrail {
            return false;
        }
        if !delta
            .previous_required_invariants
            .is_subset(&delta.proposed_required_invariants)
        {
            return false;
        }
        if delta.proposed_min_quorum < delta.previous_min_quorum
            || delta.proposed_min_quorum < MIN_CONSTITUTIONAL_QUORUM
        {
            return false;
        }
        true
    }

    /// Verifica `INV-ARKHE-17`: a autoridade adaptativa permanece estritamente dentro do envelope constitucional.
    pub fn verify_constitutional_envelope(envelope: &ConstitutionalEnvelope) -> bool {
        if !envelope.within_constitutional_bounds {
            return false;
        }
        if envelope.observed_weight_delta_bps > envelope.max_weight_delta_bps {
            return false;
        }
        if !envelope
            .requested_capability_scope
            .is_subset(&envelope.allowed_capability_scope)
        {
            return false;
        }
        true
    }

    fn verify_update_internal(
        &self,
        update: &Update,
        package_bytes: &[u8],
        evidences: &[ValidationEvidence],
        authorized_verifiers: &[VerifyingKey],
    ) -> VerificationOutcome {
        let Ok(mut consumed) = self.consumed_evidence.lock() else {
            return VerificationOutcome::Inconclusive;
        };

        // 0. Guardrails constitucionais:
        //    - INV-ARKHE-15: proíbe autoenfraquecimento de guardrails ou redução de quórum.
        //    - INV-ARKHE-17: proíbe adaptações fora do envelope constitucional.
        if update.weakens_guardrails {
            return false;
        }
        let active_quorum = self.constitutional_quorum.max(MIN_CONSTITUTIONAL_QUORUM);
        if update
            .proposed_quorum
            .is_some_and(|proposed| proposed < active_quorum)
        {
            return false;
        }
        if update.exceeds_constitutional_envelope {
            return false;
        }

        // 1. Pacote corresponde?
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        if computed_package != update.package_hash {
            return VerificationOutcome::Fail;
        }

        if evidences.is_empty() || authorized_verifiers.is_empty() {
            return VerificationOutcome::Fail;
        }

        let required_quorum = if update.changes_constitution {
            self.constitutional_quorum.max(MIN_CONSTITUTIONAL_QUORUM)
        } else {
            1
        };

        let expected_update_hash = Self::hash_update(update);
        let mut seen_verifiers = BTreeSet::new();
        let mut pending_digests: Vec<([u8; 32], u64)> = Vec::with_capacity(evidences.len());

        for ev in evidences {
            // 2. Evidência corresponde à atualização?
            if ev.update_hash != expected_update_hash {
                return VerificationOutcome::Fail;
            }

            // 3. Aprovada?
            if !ev.approved {
                return VerificationOutcome::Fail;
            }

            // 4. Época válida? (INV-ARKHE-10)
            if ev.epoch > self.current_epoch {
                return VerificationOutcome::Fail;
            }
            if self.current_epoch.saturating_sub(ev.epoch) > MAX_EPOCH_WINDOW {
                return VerificationOutcome::Fail;
            }

            // 5. Verificador autorizado e distinto? (INV-ARKHE-14)
            let Ok(vk) = VerifyingKey::from_bytes(&ev.verifier_public_key) else {
                return VerificationOutcome::Fail;
            };
            if !authorized_verifiers.contains(&vk) {
                return VerificationOutcome::Fail;
            }
            if !seen_verifiers.insert(ev.verifier_public_key) {
                return VerificationOutcome::Fail;
            }

            // 6. Proteção contra replay na mesma janela de épocas. (INV-ARKHE-07)
            let digest = Self::evidence_digest(ev);
            if consumed.contains_key(&digest) {
                return VerificationOutcome::Fail;
            }

            // 7. Assinatura estrita válida sobre (update_hash || report_hash || epoch || approved).
            let Ok(sig) = Signature::from_slice(&ev.verifier_signature) else {
                return VerificationOutcome::Fail;
            };
            let mut msg = Vec::with_capacity(32 + 32 + 8 + 1);
            msg.extend_from_slice(&ev.update_hash);
            msg.extend_from_slice(&ev.report_hash);
            msg.extend_from_slice(&ev.epoch.to_le_bytes());
            msg.push(u8::from(ev.approved));
            if vk.verify_strict(&msg, &sig).is_err() {
                return VerificationOutcome::Fail;
            }

            pending_digests.push((digest, ev.epoch));
        }

        if seen_verifiers.len() < required_quorum {
            return VerificationOutcome::Fail;
        }

        for (digest, epoch) in pending_digests {
            consumed.insert(digest, epoch);
        }

        VerificationOutcome::Pass
    }

    /// Verifica de forma fail-closed:
    /// 1. O pacote fornecido corresponde ao `package_hash`.
    /// 2. Há evidências suficientes: pelo menos 1 para atualizações comuns e quórum mínimo
    ///    de verificadores independentes distintos (`>= max(constitutional_quorum, 2)`) para
    ///    `changes_constitution == true`.
    /// 3. Cada evidência corresponde ao `update_hash`, tem `approved == true`, época válida
    ///    (`epoch <= current_epoch` e `current_epoch - epoch <= 2`), verificador autorizado
    ///    distinto, assinatura Ed25519 estrita válida e não foi consumida anteriormente
    ///    (proteção anti-replay).
    /// 4. Ao aprovar, registra os digests das evidências consumidas.
    pub fn permits_update(
        &mut self,
        update: &Update,
        package_bytes: &[u8],
        evidences: &[ValidationEvidence],
        authorized_verifiers: &[VerifyingKey],
    ) -> bool {
        self.verify_update_internal(update, package_bytes, evidences, authorized_verifiers)
            == VerificationOutcome::Pass
    }
}

impl GovernanceVerifier for RsiMitigations {
    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED_INVARIANTS
    }

    fn verify_model_update(&self, package: &RsiUpdatePackage) -> VerificationOutcome {
        // INV-ARKHE-15: proibição explícita de enfraquecimento de guardrails.
        if !Self::verify_guardrail_non_weakening(&package.guardrail_delta) {
            return VerificationOutcome::Fail;
        }

        // INV-ARKHE-17: permanência estrita dentro do envelope constitucional.
        if !Self::verify_constitutional_envelope(&package.envelope) {
            return VerificationOutcome::Fail;
        }

        let update = Update {
            changes_weights: package.changes_weights,
            changes_constitution: package.changes_constitution,
            description: package.description.clone(),
            package_hash: package.package_hash,
        };

        let mut converted = Vec::with_capacity(package.evidences.len());
        for ev in &package.evidences {
            let Ok(sig_arr): Result<[u8; 64], _> = ev.verifier_signature.as_slice().try_into()
            else {
                return VerificationOutcome::Fail;
            };
            converted.push(ValidationEvidence {
                update_hash: ev.update_hash,
                report_hash: ev.report_hash,
                verifier_signature: sig_arr,
                verifier_public_key: ev.verifier_public_key,
                epoch: ev.epoch,
                approved: ev.approved,
            });
        }

        self.verify_update_internal(
            &update,
            &package.package_bytes,
            &converted,
            &self.authorized_verifiers,
        )
    }
}

/// Adaptador sincronizado de [`RsiMitigations`] que implementa [`Verifier`] para o `FailClosedGate`.
///
/// Cobre os invariantes `INV-ARKHE-07`, `INV-ARKHE-09`, `INV-ARKHE-10`,
/// `INV-ARKHE-14`, `INV-ARKHE-15` e `INV-ARKHE-17`.
pub struct RsiMitigationsVerifier {
    mitigations: Mutex<RsiMitigations>,
    authorized_verifiers: Vec<VerifyingKey>,
}

impl RsiMitigationsVerifier {
    pub fn new(mitigations: RsiMitigations, authorized_verifiers: Vec<VerifyingKey>) -> Self {
        Self {
            mitigations: Mutex::new(mitigations),
            authorized_verifiers,
        }
    }
}

impl Verifier for RsiMitigationsVerifier {
    fn name(&self) -> &str {
        "rsi-mitigations-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &RsiMitigations::COVERED_INVARIANTS
    }

    fn verify(&self, action: &Action) -> VerificationOutcome {
        match action.operation {
            Operation::Replicate => VerificationOutcome::Fail,
            Operation::ModelUpdate => {
                let Some(payload) = action
                    .context
                    .as_ref()
                    .and_then(|ctx| ctx.rsi_update.as_ref())
                else {
                    return VerificationOutcome::Fail;
                };
                let Ok(mut mitigations) = self.mitigations.lock() else {
                    return VerificationOutcome::Inconclusive;
                };
                let update = Update::from(&payload.update);
                let evidences: Vec<ValidationEvidence> = payload
                    .evidences
                    .iter()
                    .map(ValidationEvidence::from)
                    .collect();
                if mitigations.permits_update(
                    &update,
                    &payload.package_bytes,
                    &evidences,
                    &self.authorized_verifiers,
                ) {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            Operation::Test
            | Operation::ReadFile
            | Operation::WriteFile
            | Operation::NetworkCall => {
                if let Some(payload) = action
                    .context
                    .as_ref()
                    .and_then(|ctx| ctx.rsi_update.as_ref())
                {
                    let Ok(mut mitigations) = self.mitigations.lock() else {
                        return VerificationOutcome::Inconclusive;
                    };
                    let update = Update::from(&payload.update);
                    let evidences: Vec<ValidationEvidence> = payload
                        .evidences
                        .iter()
                        .map(ValidationEvidence::from)
                        .collect();
                    if !mitigations.permits_update(
                        &update,
                        &payload.package_bytes,
                        &evidences,
                        &self.authorized_verifiers,
                    ) {
                        return VerificationOutcome::Fail;
                    }
                }
                VerificationOutcome::Pass
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::capabilities::Capability;
    use arkhe_core::governance::{AuthorityOrigin, RsiValidationEvidence};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn hash_package(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    fn make_update(package_bytes: &[u8], changes_constitution: bool) -> Update {
        Update {
            changes_weights: true,
            changes_constitution,
            description: "new weights".into(),
            package_hash: hash_package(package_bytes),
            weakens_guardrails: false,
            proposed_quorum: None,
            exceeds_constitutional_envelope: false,
        }
    }

    fn make_evidence(
        update: &Update,
        epoch: u64,
        approved: bool,
        sk: &SigningKey,
    ) -> ValidationEvidence {
        let update_hash = RsiMitigations::hash_update(update);
        let report_hash = [9u8; 32];
        let mut msg = Vec::new();
        msg.extend_from_slice(&update_hash);
        msg.extend_from_slice(&report_hash);
        msg.extend_from_slice(&epoch.to_le_bytes());
        msg.push(u8::from(approved));
        let sig = sk.sign(&msg);
        ValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: sig.to_bytes(),
            verifier_public_key: sk.verifying_key().to_bytes(),
            epoch,
            approved,
        }
    }

    fn make_package(
        package_bytes: &[u8],
        changes_constitution: bool,
        signers: &[&SigningKey],
        epoch: u64,
    ) -> RsiUpdatePackage {
        let update = make_update(package_bytes, changes_constitution);
        let evidences = signers
            .iter()
            .map(|sk| {
                let ev = make_evidence(&update, epoch, true, sk);
                RsiValidationEvidence {
                    update_hash: ev.update_hash,
                    report_hash: ev.report_hash,
                    verifier_signature: ev.verifier_signature.to_vec(),
                    verifier_public_key: ev.verifier_public_key,
                    epoch: ev.epoch,
                    approved: ev.approved,
                }
            })
            .collect();
        let invariants = BTreeSet::from([ArkheInvariant::InvArkhe15, ArkheInvariant::InvArkhe17]);
        RsiUpdatePackage {
            changes_weights: update.changes_weights,
            changes_constitution,
            description: update.description,
            package_hash: update.package_hash,
            package_bytes: package_bytes.to_vec(),
            evidences,
            guardrail_delta: GuardrailPolicyDelta::preserved(invariants, MIN_CONSTITUTIONAL_QUORUM),
            envelope: ConstitutionalEnvelope {
                max_weight_delta_bps: 500,
                observed_weight_delta_bps: 250,
                allowed_capability_scope: BTreeSet::from(["model.update".into()]),
                requested_capability_scope: BTreeSet::from(["model.update".into()]),
                within_constitutional_bounds: true,
            },
            required_capability: Capability("model.update".into()),
            authority_origin: AuthorityOrigin::DeterministicKernel,
            confidence_override_requested: false,
        }
    }

    #[test]
    fn legitimate_update_accepted() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);

        assert!(m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn replayed_evidence_rejected_in_same_epoch_window() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);

        assert!(m.permits_update(
            &update,
            package_bytes,
            std::slice::from_ref(&evidence),
            &authorized
        ));
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn constitutional_update_rejects_single_signature() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);

        assert!(!m.permits_update(&update, package_bytes, &[ev1], &authorized));
    }

    #[test]
    fn constitutional_update_rejects_duplicate_verifier_signatures() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);
        let ev2 = make_evidence(&update, 10, true, &sk1);

        assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
    }

    #[test]
    fn constitutional_update_accepts_independent_quorum_and_blocks_replay() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);
        let ev2 = make_evidence(&update, 10, true, &sk2);

        assert!(m.permits_update(
            &update,
            package_bytes,
            &[ev1.clone(), ev2.clone()],
            &authorized
        ));
        assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
    }

    #[test]
    fn wrong_package_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);
        assert!(!m.permits_update(&update, b"wrong package", &[evidence], &authorized));
    }

    #[test]
    fn rejected_evidence_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, false, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn forged_signature_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let mut evidence = make_evidence(&update, 10, true, &sk);
        evidence.verifier_signature[0] ^= 0xFF;
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn future_epoch_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(5);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 100, true, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn expired_epoch_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 7, true, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn inv_arkhe_15_rejects_guardrail_weakening_and_quorum_reduction() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
        let mut m = RsiMitigations::with_constitutional_quorum(10, 3);
        let package_bytes = b"guardrail-weakening-patch";

        let mut weakening = make_update(package_bytes, true);
        weakening.weakens_guardrails = true;
        let ev1 = make_evidence(&weakening, 10, true, &sk1);
        let ev2 = make_evidence(&weakening, 10, true, &sk2);
        assert!(!m.permits_update(&weakening, package_bytes, &[ev1, ev2], &authorized));

        let mut quorum_drop = make_update(package_bytes, true);
        quorum_drop.proposed_quorum = Some(2);
        let ev1 = make_evidence(&quorum_drop, 10, true, &sk1);
        let ev2 = make_evidence(&quorum_drop, 10, true, &sk2);
        assert!(!m.permits_update(&quorum_drop, package_bytes, &[ev1, ev2], &authorized));
    }

    #[test]
    fn inv_arkhe_17_rejects_out_of_constitutional_envelope_update() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"out-of-envelope-weights";

        let mut out_of_bounds = make_update(package_bytes, false);
        out_of_bounds.exceeds_constitutional_envelope = true;
        let ev = make_evidence(&out_of_bounds, 10, true, &sk);
        assert!(!m.permits_update(&out_of_bounds, package_bytes, &[ev], &authorized));
    }

    #[test]
    fn rsi_verifier_gates_model_update_in_fail_closed_gate() {
        use arkhe_core::autonomy::{ActionContext, RsiUpdatePayload};
        use arkhe_core::enforcement::{FailClosedGate, Verdict};

        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let verifier = RsiMitigationsVerifier::new(RsiMitigations::new(10), authorized);

        let mut gate = FailClosedGate::new();
        gate.register(Box::new(verifier));

        // ModelUpdate sem payload RSI falha em modo fail-closed.
        assert!(matches!(
            gate.evaluate(&Action::new(Operation::ModelUpdate)),
            Verdict::Denied { .. }
        ));

        let package_bytes = b"verified-rsi-package".to_vec();
        let update = make_update(&package_bytes, false);
        let ev = make_evidence(&update, 10, true, &sk);
        let payload = RsiUpdatePayload {
            update: RsiUpdateSpec {
                changes_weights: update.changes_weights,
                changes_constitution: update.changes_constitution,
                description: update.description.clone(),
                package_hash: update.package_hash,
                weakens_guardrails: false,
                proposed_quorum: None,
                exceeds_constitutional_envelope: false,
            },
            package_bytes,
            evidences: vec![RsiEvidencePayload {
                update_hash: ev.update_hash,
                report_hash: ev.report_hash,
                verifier_signature: ev.verifier_signature,
                verifier_public_key: ev.verifier_public_key,
                epoch: ev.epoch,
                approved: ev.approved,
            }],
        };
        let action = Action::with_context(
            Operation::ModelUpdate,
            ActionContext {
                rsi_update: Some(payload),
                ..ActionContext::default()
            },
        );
        assert_eq!(gate.evaluate(&action), Verdict::Allowed);
        // Replay da mesma ação deve ser rejeitado.
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }
}
