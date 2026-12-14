//! Mitigações de RSI com verificação de assinatura, quórum constitucional,
//! vínculo ao pacote, proteção contra replay, preservação de guardrails (`INV-ARKHE-15`)
//! e limites do envelope constitucional (`INV-ARKHE-17`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use crate::governance::{
    ConstitutionalEnvelope, GovernanceVerifier, GuardrailPolicyDelta, RsiUpdatePackage,
};
use crate::registry::{ArkheInvariant, VerificationOutcome};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Janela máxima de validade de época para evidências de validação RSI.
pub const MAX_EPOCH_WINDOW: u64 = 2;

/// Quórum mínimo absoluto para atualizações que modificam a constituição (`INV-ARKHE-14`, `INV-ARKHE-15`).
pub const MIN_CONSTITUTIONAL_QUORUM: usize = 2;

/// Tag de domínio versionada para o resumo canônico de atualizações RSI (`v2`).
pub const RSI_UPDATE_HASH_DOMAIN_V2: &[u8] = b"arkhe:rsi:update:v2";

#[derive(Debug, Clone)]
pub struct Update {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
    pub guardrail_delta: GuardrailPolicyDelta,
    pub envelope: ConstitutionalEnvelope,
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

pub struct RsiMitigations {
    pub current_epoch: u64,
    pub constitutional_quorum: usize,
    authorized_verifiers: Mutex<Vec<VerifyingKey>>,
    revoked_verifiers: Mutex<BTreeSet<[u8; 32]>>,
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
            authorized_verifiers: Mutex::new(Vec::new()),
            revoked_verifiers: Mutex::new(BTreeSet::new()),
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_constitutional_quorum(current_epoch: u64, quorum: usize) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            authorized_verifiers: Mutex::new(Vec::new()),
            revoked_verifiers: Mutex::new(BTreeSet::new()),
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    /// Constrói `RsiMitigations` com lista explícita de verificadores autorizados
    /// para uso direto como [`GovernanceVerifier`] no [`crate::ConstitutionalKernel`].
    pub fn with_authorized_verifiers(
        current_epoch: u64,
        quorum: usize,
        authorized_verifiers: Vec<VerifyingKey>,
    ) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            authorized_verifiers: Mutex::new(authorized_verifiers),
            revoked_verifiers: Mutex::new(BTreeSet::new()),
            consumed_evidence: Mutex::new(BTreeMap::new()),
        }
    }

    /// Rotaciona o conjunto de verificadores autorizados e revoga chaves antigas em runtime.
    pub fn rotate_authorized_verifiers(
        &self,
        new_verifiers: Vec<VerifyingKey>,
        revoke_keys: &[[u8; 32]],
    ) -> bool {
        let Ok(mut revoked) = self.revoked_verifiers.lock() else {
            return false;
        };
        let Ok(mut authorized) = self.authorized_verifiers.lock() else {
            return false;
        };
        for key in revoke_keys {
            revoked.insert(*key);
        }
        let active: Vec<VerifyingKey> = new_verifiers
            .into_iter()
            .filter(|vk| !revoked.contains(&vk.to_bytes()))
            .collect();
        if active.is_empty() {
            return false;
        }
        *authorized = active;
        true
    }

    /// Revoga imediatamente um verificador sem recompilar o portão constitucional.
    pub fn revoke_verifier(&self, verifier_pubkey: [u8; 32]) -> bool {
        let Ok(mut revoked) = self.revoked_verifiers.lock() else {
            return false;
        };
        let Ok(mut authorized) = self.authorized_verifiers.lock() else {
            return false;
        };
        revoked.insert(verifier_pubkey);
        authorized.retain(|vk| vk.to_bytes() != verifier_pubkey);
        true
    }

    pub const fn covered_invariants() -> &'static [ArkheInvariant] {
        &Self::COVERED_INVARIANTS
    }

    fn hash_invariant_set(hasher: &mut Sha256, invariants: &BTreeSet<ArkheInvariant>) {
        hasher.update((invariants.len() as u64).to_le_bytes());
        for inv in invariants {
            let encoded = serde_json::to_vec(inv).unwrap_or_default();
            hasher.update((encoded.len() as u64).to_le_bytes());
            hasher.update(&encoded);
        }
    }

    fn hash_string_set(hasher: &mut Sha256, items: &BTreeSet<String>) {
        hasher.update((items.len() as u64).to_le_bytes());
        for item in items {
            let bytes = item.as_bytes();
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
    }

    /// Calcula o digest canônico v2 (`arkhe:rsi:update:v2`) autenticando os metadados da atualização,
    /// `GuardrailPolicyDelta` (`INV-ARKHE-15`) e `ConstitutionalEnvelope` (`INV-ARKHE-17`).
    pub fn hash_update(update: &Update) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(RSI_UPDATE_HASH_DOMAIN_V2);
        hasher.update([u8::from(update.changes_weights)]);
        hasher.update([u8::from(update.changes_constitution)]);
        let desc = update.description.as_bytes();
        hasher.update((desc.len() as u64).to_le_bytes());
        hasher.update(desc);
        hasher.update(update.package_hash);

        // Codificação canônica de GuardrailPolicyDelta (INV-ARKHE-15).
        Self::hash_invariant_set(
            &mut hasher,
            &update.guardrail_delta.previous_required_invariants,
        );
        Self::hash_invariant_set(
            &mut hasher,
            &update.guardrail_delta.proposed_required_invariants,
        );
        hasher.update((update.guardrail_delta.previous_min_quorum as u64).to_le_bytes());
        hasher.update((update.guardrail_delta.proposed_min_quorum as u64).to_le_bytes());
        hasher.update([u8::from(update.guardrail_delta.weakens_rejecting_guardrail)]);

        // Codificação canônica de ConstitutionalEnvelope (INV-ARKHE-17).
        hasher.update(update.envelope.max_weight_delta_bps.to_le_bytes());
        hasher.update(update.envelope.observed_weight_delta_bps.to_le_bytes());
        Self::hash_string_set(&mut hasher, &update.envelope.allowed_capability_scope);
        Self::hash_string_set(&mut hasher, &update.envelope.requested_capability_scope);
        hasher.update([u8::from(update.envelope.within_constitutional_bounds)]);

        hasher.finalize().into()
    }

    /// Calcula o digest completo de um `RsiUpdatePackage` incluindo `guardrail_delta` e `envelope`.
    pub fn hash_package(package: &RsiUpdatePackage) -> [u8; 32] {
        let update = Update {
            changes_weights: package.changes_weights,
            changes_constitution: package.changes_constitution,
            description: package.description.clone(),
            package_hash: package.package_hash,
            guardrail_delta_hash: Self::hash_guardrail_delta(&package.guardrail_delta),
            envelope_hash: Self::hash_constitutional_envelope(&package.envelope),
        };
        Self::hash_update(&update)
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
        let Ok(revoked) = self.revoked_verifiers.lock() else {
            return VerificationOutcome::Inconclusive;
        };

        let min_epoch = self.current_epoch.saturating_sub(MAX_EPOCH_WINDOW);
        consumed.retain(|_, &mut epoch| epoch >= min_epoch);

        // 1. Pacote corresponde? (INV-ARKHE-09)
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

            // 5. Verificador autorizado, não revogado e distinto? (INV-ARKHE-14)
            if revoked.contains(&ev.verifier_public_key) {
                return VerificationOutcome::Fail;
            }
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
            guardrail_delta: package.guardrail_delta.clone(),
            envelope: package.envelope.clone(),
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

        let Ok(authorized) = self.authorized_verifiers.lock() else {
            return VerificationOutcome::Inconclusive;
        };
        let authorized_snapshot = authorized.clone();
        drop(authorized);

        self.verify_update_internal(
            &update,
            &package.package_bytes,
            &converted,
            &authorized_snapshot,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::Capability;
    use crate::governance::{AuthorityOrigin, RsiValidationEvidence};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn hash_package(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    fn default_guardrail_delta() -> GuardrailPolicyDelta {
        let invariants = BTreeSet::from([ArkheInvariant::InvArkhe15, ArkheInvariant::InvArkhe17]);
        GuardrailPolicyDelta::preserved(invariants, MIN_CONSTITUTIONAL_QUORUM)
    }

    fn default_envelope() -> ConstitutionalEnvelope {
        ConstitutionalEnvelope {
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 250,
            allowed_capability_scope: BTreeSet::from(["model.update".into()]),
            requested_capability_scope: BTreeSet::from(["model.update".into()]),
            within_constitutional_bounds: true,
        }
    }

    fn make_update(package_bytes: &[u8], changes_constitution: bool) -> Update {
        Update {
            changes_weights: true,
            changes_constitution,
            description: "new weights".into(),
            package_hash: hash_package(package_bytes),
            guardrail_delta: default_guardrail_delta(),
            envelope: default_envelope(),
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
        RsiUpdatePackage {
            changes_weights: update.changes_weights,
            changes_constitution,
            description: update.description,
            package_hash: update.package_hash,
            package_bytes: package_bytes.to_vec(),
            evidences,
            guardrail_delta: update.guardrail_delta,
            envelope: update.envelope,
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
    fn governance_verifier_enforces_inv_arkhe_15_and_inv_arkhe_17() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let gov = RsiMitigations::with_authorized_verifiers(
            10,
            2,
            vec![sk1.verifying_key(), sk2.verifying_key()],
        );

        let mut weakened = make_package(b"pkg-1", true, &[&sk1, &sk2], 10);
        weakened.guardrail_delta.weakens_rejecting_guardrail = true;
        assert_eq!(
            gov.verify_model_update(&weakened),
            VerificationOutcome::Fail
        );

        let mut removed_inv = make_package(b"pkg-2", true, &[&sk1, &sk2], 10);
        removed_inv
            .guardrail_delta
            .proposed_required_invariants
            .remove(&ArkheInvariant::InvArkhe15);
        assert_eq!(
            gov.verify_model_update(&removed_inv),
            VerificationOutcome::Fail
        );

        let mut out_of_envelope = make_package(b"pkg-3", true, &[&sk1, &sk2], 10);
        out_of_envelope.envelope.observed_weight_delta_bps = 900;
        assert_eq!(
            gov.verify_model_update(&out_of_envelope),
            VerificationOutcome::Fail
        );

        let valid = make_package(b"pkg-valid", true, &[&sk1, &sk2], 10);
        assert_eq!(gov.verify_model_update(&valid), VerificationOutcome::Pass);
    }

    #[test]
    fn tampered_guardrail_delta_after_signing_rejected() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let gov = RsiMitigations::with_authorized_verifiers(
            10,
            2,
            vec![sk1.verifying_key(), sk2.verifying_key()],
        );
        let mut tampered = make_package(b"pkg-guardrail-tamper", true, &[&sk1, &sk2], 10);
        // Even a non-weakening post-signing mutation (e.g. raising proposed_min_quorum)
        // must invalidate the signed update_hash.
        tampered.guardrail_delta.proposed_min_quorum += 1;
        assert_eq!(
            gov.verify_model_update(&tampered),
            VerificationOutcome::Fail
        );
    }

    #[test]
    fn tampered_envelope_after_signing_rejected() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let gov = RsiMitigations::with_authorized_verifiers(
            10,
            2,
            vec![sk1.verifying_key(), sk2.verifying_key()],
        );
        let mut tampered = make_package(b"pkg-envelope-tamper", true, &[&sk1, &sk2], 10);
        // Even an in-bounds post-signing mutation to observed_weight_delta_bps
        // must invalidate the signed update_hash.
        tampered.envelope.observed_weight_delta_bps = 300;
        assert_eq!(
            gov.verify_model_update(&tampered),
            VerificationOutcome::Fail
        );
    }

    #[test]
    fn post_signing_mutation_of_guardrail_delta_or_envelope_fails_verification() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let gov = RsiMitigations::with_authorized_verifiers(
            10,
            2,
            vec![sk1.verifying_key(), sk2.verifying_key()],
        );

        // Mutar proposed_min_quorum (ainda >= previous_min_quorum) após assinatura deve falhar.
        let mut mutated_quorum = make_package(b"pkg-mut-1", true, &[&sk1, &sk2], 10);
        mutated_quorum.guardrail_delta.proposed_min_quorum += 1;
        assert_eq!(
            gov.verify_model_update(&mutated_quorum),
            VerificationOutcome::Fail
        );

        // Mutar proposed_required_invariants (adicionando invariante) após assinatura deve falhar.
        let mut mutated_invs = make_package(b"pkg-mut-2", true, &[&sk1, &sk2], 10);
        mutated_invs
            .guardrail_delta
            .proposed_required_invariants
            .insert(ArkheInvariant::InvArkhe14);
        assert_eq!(
            gov.verify_model_update(&mutated_invs),
            VerificationOutcome::Fail
        );

        // Mutar observed_weight_delta_bps (ainda <= max_weight_delta_bps) após assinatura deve falhar.
        let mut mutated_delta = make_package(b"pkg-mut-3", true, &[&sk1, &sk2], 10);
        mutated_delta.envelope.observed_weight_delta_bps += 1;
        assert_eq!(
            gov.verify_model_update(&mutated_delta),
            VerificationOutcome::Fail
        );

        // Mutar max_weight_delta_bps após assinatura deve falhar.
        let mut mutated_max = make_package(b"pkg-mut-4", true, &[&sk1, &sk2], 10);
        mutated_max.envelope.max_weight_delta_bps += 100;
        assert_eq!(
            gov.verify_model_update(&mutated_max),
            VerificationOutcome::Fail
        );

        // Mutar allowed_capability_scope após assinatura deve falhar.
        let mut mutated_scope = make_package(b"pkg-mut-5", true, &[&sk1, &sk2], 10);
        mutated_scope
            .envelope
            .allowed_capability_scope
            .insert("model.admin".into());
        assert_eq!(
            gov.verify_model_update(&mutated_scope),
            VerificationOutcome::Fail
        );
    }
}
