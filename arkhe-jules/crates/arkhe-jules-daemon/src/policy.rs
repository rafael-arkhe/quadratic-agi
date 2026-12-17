use arkhe_jules_core::{CognitiveOperation, ContentHash, WorkIntent, WorkIntentType};
use arkhe_jules_kernel::{
    Binding, EvidenceKindRequirement, GatePhase, PolicyError, PolicyEvaluator, RequiredEvidence,
};
use arkhe_jules_worker::JULES_MODULE_ID;

/// Deterministic approval evidence hash derived solely from the intent and policy digest.
pub fn approval_evidence_hash(
    operation_id: &ContentHash,
    parameters_digest: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/APPROVAL/v1",
        &[
            operation_id.as_bytes(),
            parameters_digest.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

/// Deterministic post-execution promotion approval hash bound to `operation_id`,
/// verified `WorkerExecutionRecord` hash, and `policy_digest`.
pub fn promotion_approval_hash(
    operation_id: &ContentHash,
    wer_record_hash: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/PROMOTION_APPROVAL/v1",
        &[
            operation_id.as_bytes(),
            wer_record_hash.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

pub struct JulesPolicy {
    pub policy_digest: ContentHash,
    pub promotion_min_signers: usize,
}

impl JulesPolicy {
    pub fn new(policy_digest: ContentHash) -> Self {
        Self {
            policy_digest,
            promotion_min_signers: 1,
        }
    }

    pub fn with_promotion_min_signers(mut self, min_signers: usize) -> Self {
        self.promotion_min_signers = min_signers.max(1);
        self
    }
}

impl PolicyEvaluator for JulesPolicy {
    fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        if policy_digest != &self.policy_digest {
            return Err(PolicyError::DigestMismatch);
        }

        match intent.intent_type {
            WorkIntentType::RunJulesSession => match phase {
                GatePhase::PreDispatch => {
                    let approval_hash = approval_evidence_hash(
                        &intent.operation_id(),
                        &intent.parameters_digest(),
                        policy_digest,
                    );
                    Ok(vec![RequiredEvidence {
                        evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                        evidence_hash: Some(approval_hash),
                    }])
                }
                GatePhase::PostExecution => Ok(vec![RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::WorkerExecution {
                        allowed_modules: vec![JULES_MODULE_ID.to_string()],
                        allowed_operations: vec![CognitiveOperation::Decide],
                        binding: Binding::OperationId,
                    },
                    evidence_hash: None,
                }]),
                GatePhase::Promotion => Ok(vec![
                    RequiredEvidence {
                        evidence_kind: EvidenceKindRequirement::WorkerExecution {
                            allowed_modules: vec![JULES_MODULE_ID.to_string()],
                            allowed_operations: vec![CognitiveOperation::Decide],
                            binding: Binding::OperationId,
                        },
                        evidence_hash: None,
                    },
                    RequiredEvidence {
                        evidence_kind: EvidenceKindRequirement::Approval {
                            min_signers: self.promotion_min_signers,
                        },
                        evidence_hash: None,
                    },
                ]),
            },
            _ => Err(PolicyError::UnmappedIntent),
        }
    }
}
