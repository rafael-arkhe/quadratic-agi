//! Subdomínio de execução de ações desktop, kill-switch e rate-limit de `ContainmentGate`.
//!
//! Este módulo congela o contrato público de `ContainmentGate` para o fluxo desktop:
//! - `ContainmentGate::with_desktop_policy`
//! - `ContainmentGate::desktop_policy`
//! - `ContainmentGate::trigger_desktop_kill_switch`
//! - `ContainmentGate::is_desktop_kill_switch_engaged`
//! - `ContainmentGate::execute_desktop_action`
//! - `ContainmentGate::execute_desktop_action_at`

use crate::containment::ContainmentGate;
use crate::desktop::{DesktopAction, DesktopDriver, DesktopWindowPolicy};
use crate::evidence::Evidence;
use crate::journal_store::pre_dispatch_evidence_digest;
use crate::policy::GatePhase;
use crate::safety_plane::{
    targets_safety_plane_override, ContainmentRejection, DesktopExecutionReceipt, DispatchPermit,
};
use arkhe_jules_core::{Timestamp, WorkIntent};
use arkhe_jules_journal::{
    __containment_internal::{mint_abort_commit_proof, mint_session_promotion_proof},
    LeaseToken, DEFAULT_LEASE_TTL_SECS,
};
use std::sync::atomic::Ordering;

impl ContainmentGate {
    /// Configura a política fail-closed de janela, aprovação humana e rate-limit para `DesktopAction`.
    #[must_use]
    pub fn with_desktop_policy(mut self, policy: DesktopWindowPolicy) -> Self {
        self.desktop_policy = Some(policy);
        self
    }

    /// Retorna a política de desktop configurada, se houver.
    pub fn desktop_policy(&self) -> Option<&DesktopWindowPolicy> {
        self.desktop_policy.as_ref()
    }

    /// Aciona imediatamente o kill-switch de automação de desktop em modo fail-closed irrevogável.
    pub fn trigger_desktop_kill_switch(&self) {
        self.desktop_kill_switch.store(true, Ordering::SeqCst);
    }

    /// Indica se o kill-switch de automação de desktop está acionado.
    pub fn is_desktop_kill_switch_engaged(&self) -> bool {
        self.desktop_kill_switch.load(Ordering::SeqCst)
    }

    /// Autoriza e despacha uma `DesktopAction` através do pipeline único fail-closed do
    /// `ContainmentGate` e do `Journal`, usando o relógio atual (`Timestamp::now()`).
    pub fn execute_desktop_action(
        &self,
        intent: &WorkIntent,
        action: &DesktopAction,
        driver: &dyn DesktopDriver,
    ) -> Result<DesktopExecutionReceipt, ContainmentRejection> {
        self.execute_desktop_action_at(intent, action, driver, Timestamp::now())
    }

    /// Autoriza e despacha uma `DesktopAction` no instante determinístico `now`.
    ///
    /// Invariantes fail-closed aplicadas antes de qualquer invocação ao `DesktopDriver`:
    /// 1. Kill-switch imediato (`DesktopKillSwitchEngaged`).
    /// 2. Política de janela configurada e correspondência exata em `allowed_app_ids`.
    /// 3. Para ações mutáveis (`Click`, `TypeText`, `Hotkey`), `require_human_approval == true`,
    ///    `min_signers >= 1` e verificação criptográfica de `Evidence::Approval` via pipeline único.
    /// 4. Proteção contra override do plano de segurança e vínculo criptográfico entre
    ///    `intent.parameters_digest()` e o payload CBOR canônico da `DesktopAction`
    ///    (`DesktopActionIntentMismatch`).
    /// 5. `SafetyClearance` válida e estado no `Journal`.
    /// 6. Rate-limit em janela deslizante de 60 segundos (`max_actions_per_minute`).
    /// 7. Aquisição atômica de lease no `Journal` com propagação da época de fencing real
    ///    (`dispatch_fencing_epoch`) e aborto fail-closed do lease em erro do `DesktopDriver`.
    pub fn execute_desktop_action_at(
        &self,
        intent: &WorkIntent,
        action: &DesktopAction,
        driver: &dyn DesktopDriver,
        now: Timestamp,
    ) -> Result<DesktopExecutionReceipt, ContainmentRejection> {
        if self.desktop_kill_switch.load(Ordering::SeqCst) {
            return Err(ContainmentRejection::DesktopKillSwitchEngaged);
        }

        let desktop_policy = self
            .desktop_policy
            .as_ref()
            .ok_or(ContainmentRejection::DesktopPolicyNotConfigured)?;

        if !desktop_policy.is_app_allowed(action.app_id()) {
            return Err(ContainmentRejection::DesktopWindowNotAllowed {
                app_id: action.app_id().to_string(),
            });
        }

        if action.is_mutating() {
            if !desktop_policy.require_human_approval {
                return Err(ContainmentRejection::DesktopApprovalRequired);
            }
            if desktop_policy.min_signers == 0 {
                return Err(ContainmentRejection::Policy(
                    "min_signers must be at least 1".into(),
                ));
            }
        }

        if targets_safety_plane_override(intent) {
            return Err(ContainmentRejection::RejectedAuthorityViolation);
        }

        let expected_params_digest = action
            .expected_intent_parameters_digest()
            .map_err(|e| ContainmentRejection::Policy(e.to_string()))?;
        let actual_params_digest = intent.parameters_digest();
        if expected_params_digest != actual_params_digest {
            return Err(ContainmentRejection::DesktopActionIntentMismatch {
                expected: expected_params_digest,
                actual: actual_params_digest,
            });
        }

        let clearance_key = crate::evidence::safety_clearance_evidence_hash(
            &intent.operation_id(),
            &actual_params_digest,
            &self.policy_digest,
        );
        let clearance = match self.evidence.get(&clearance_key) {
            Some(Evidence::SafetyClearance(c)) => c,
            Some(_) => return Err(ContainmentRejection::UnsupportedEvidenceKind),
            None => return Err(ContainmentRejection::MissingSafetyClearance),
        };

        self.verify_safety_clearance(intent, &clearance, GatePhase::PreDispatch, now)?;
        self.verify_journal(intent, GatePhase::PreDispatch)?;

        let verified = self.verify_phase_internal(intent, GatePhase::PreDispatch, None, None)?;
        if action.is_mutating() {
            let required_signers = desktop_policy.min_signers.max(1);
            if verified.verified_approval_signers == 0 {
                return Err(ContainmentRejection::DesktopApprovalRequired);
            }
            if verified.verified_approval_signers < required_signers {
                return Err(ContainmentRejection::InsufficientApprovals {
                    required: required_signers,
                    found: verified.verified_approval_signers,
                });
            }
        }

        let action_digest = action
            .canonical_digest()
            .map_err(|e| ContainmentRejection::Policy(e.to_string()))?;

        // Reserva atômica no rate-limiter em janela deslizante de 60s antes de adquirir lease.
        self.reserve_desktop_rate_limit(desktop_policy.max_actions_per_minute, now)?;

        let evidence_digest = pre_dispatch_evidence_digest(&verified.evidence_refs);
        let safety_clearance_hash = clearance
            .content_hash()
            .map_err(|e| ContainmentRejection::Policy(e.to_string()))?;

        let op_id = intent.operation_id();
        let lease_token = LeaseToken::generate();
        let lease_expires_at = Timestamp::from_secs(now.0.saturating_add(DEFAULT_LEASE_TTL_SECS));

        self.journal.acquire_dispatch_lease(
            &op_id,
            &actual_params_digest,
            &lease_token,
            &self.policy_digest,
            &safety_clearance_hash,
            &evidence_digest,
            lease_expires_at,
        )?;
        let fencing_epoch = self.journal.dispatch_fencing_epoch(&op_id)?;

        let session_promotion_proof = mint_session_promotion_proof(
            op_id,
            lease_token.clone(),
            self.policy_digest,
            safety_clearance_hash,
        );
        let abort_commit_proof = mint_abort_commit_proof(
            op_id,
            lease_token.clone(),
            self.policy_digest,
            safety_clearance_hash,
        );

        let permit = DispatchPermit {
            operation_id: op_id,
            parameters_digest: actual_params_digest,
            policy_digest: self.policy_digest,
            lease_token,
            safety_clearance_hash,
            fencing_epoch,
            pre_dispatch_evidence_refs: verified.evidence_refs,
            session_promotion_proof: Some(Box::new(session_promotion_proof)),
            reconciliation_commit_proof: None,
            abort_commit_proof: Box::new(abort_commit_proof),
        };

        let outcome = match driver.execute(action) {
            Ok(outcome) => outcome,
            Err(err) => {
                let reason = format!("desktop driver error: {err}");
                self.journal.abort_dispatch_lease(
                    &op_id,
                    permit.abort_commit_proof(),
                    permit.fencing_epoch(),
                    &reason,
                )?;
                return Err(ContainmentRejection::DesktopDriverError(err.to_string()));
            }
        };

        Ok(DesktopExecutionReceipt {
            permit,
            action_digest,
            outcome,
            executed_at: now,
        })
    }

    fn reserve_desktop_rate_limit(
        &self,
        max_actions_per_minute: u32,
        now: Timestamp,
    ) -> Result<(), ContainmentRejection> {
        if max_actions_per_minute == 0 {
            return Err(ContainmentRejection::DesktopRateLimitExceeded {
                max_actions_per_minute: 0,
                observed: 0,
            });
        }
        let mut timestamps = self.desktop_action_timestamps.lock().map_err(|_| {
            ContainmentRejection::Policy("desktop rate limiter lock poisoned".into())
        })?;
        while let Some(&front) = timestamps.front() {
            if now.0.saturating_sub(front.0) >= 60 {
                timestamps.pop_front();
            } else {
                break;
            }
        }
        if timestamps.len() >= max_actions_per_minute as usize {
            return Err(ContainmentRejection::DesktopRateLimitExceeded {
                max_actions_per_minute,
                observed: timestamps.len(),
            });
        }
        timestamps.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod contract_tests {
    use crate::containment::ContainmentGate;
    use crate::desktop::{DesktopAction, DesktopDriver, DesktopWindowPolicy};
    use crate::safety_plane::{ContainmentRejection, DesktopExecutionReceipt};
    use arkhe_jules_core::{Timestamp, WorkIntent};

    type ExecuteDesktopActionFn = fn(
        &ContainmentGate,
        &WorkIntent,
        &DesktopAction,
        &dyn DesktopDriver,
    ) -> Result<DesktopExecutionReceipt, ContainmentRejection>;
    type ExecuteDesktopActionAtFn = fn(
        &ContainmentGate,
        &WorkIntent,
        &DesktopAction,
        &dyn DesktopDriver,
        Timestamp,
    )
        -> Result<DesktopExecutionReceipt, ContainmentRejection>;

    #[test]
    fn desktop_containment_public_contract_signatures_are_frozen() {
        let _with_policy: fn(ContainmentGate, DesktopWindowPolicy) -> ContainmentGate =
            ContainmentGate::with_desktop_policy;
        let _desktop_policy: fn(&ContainmentGate) -> Option<&DesktopWindowPolicy> =
            ContainmentGate::desktop_policy;
        let _trigger_kill_switch: fn(&ContainmentGate) =
            ContainmentGate::trigger_desktop_kill_switch;
        let _is_kill_switch_engaged: fn(&ContainmentGate) -> bool =
            ContainmentGate::is_desktop_kill_switch_engaged;
        let _execute_action: ExecuteDesktopActionFn = ContainmentGate::execute_desktop_action;
        let _execute_action_at: ExecuteDesktopActionAtFn =
            ContainmentGate::execute_desktop_action_at;
    }
}
