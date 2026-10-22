use crate::evidence::{Evidence, EvidenceStore};
use crate::policy::{Binding, EvidenceKindRequirement, PolicyEvaluator};
use arkhe_jules_core::{ContentHash, WorkIntent, WorkerExecutionRecord};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalStatus {
    New,
    RetryIdempotent,
    Conflict,
}

#[derive(Debug, Clone)]
pub struct JournalConfirmation {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: JournalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Allow { evidence_refs: Vec<ContentHash>, policy_digest: ContentHash },
    Reject(ContainmentRejection),
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ContainmentRejection {
    #[error("policy evaluation failed: {0}")]
    Policy(String),
    #[error("no WorkerExecutionRecord provided")]
    MissingWorkerExecutionRecord,
    #[error("evidence hash mismatch: required {required}, found {found}")]
    EvidenceHashMismatch { required: ContentHash, found: ContentHash },
    #[error("record hash invalid: declared {declared}, computed {computed}")]
    RecordHashInvalid { declared: ContentHash, computed: ContentHash },
    #[error("module '{module}' not in allowed set")]
    ModuleNotAllowed { module: String },
    #[error("operation {operation:?} not in allowed set")]
    OperationNotAllowed { operation: arkhe_jules_core::CognitiveOperation },
    #[error("evidence {hash} not found in store")]
    MissingEvidence { hash: ContentHash },
    #[error("unsupported evidence kind — failing closed")]
    UnsupportedEvidenceKind,
    #[error("journal conflict: same OperationId with different parameters")]
    JournalConflict,
    #[error("journal confirmation does not match intent (operation_id mismatch)")]
    JournalOperationIdMismatch,
    #[error("journal parameters_digest does not match intent")]
    JournalParametersMismatch,
    #[error("intent binding missing: operation_id not in record inputs")]
    IntentBindingMissing,
    #[error("self-check failed")]
    SelfCheckFailed,
}

pub struct ContainmentGate {
    pub policy_digest: ContentHash,
    pub policy: Box<dyn PolicyEvaluator>,
    pub evidence: Box<dyn EvidenceStore>,
}

impl ContainmentGate {
    pub fn authorize(
        &self,
        intent: &WorkIntent,
        record: Option<&WorkerExecutionRecord>,
        journal: &JournalConfirmation,
    ) -> GateDecision {
        match journal.status {
            JournalStatus::Conflict => {
                return GateDecision::Reject(ContainmentRejection::JournalConflict);
            }
            JournalStatus::New | JournalStatus::RetryIdempotent => {}
        }
        if journal.operation_id != intent.operation_id() {
            return GateDecision::Reject(ContainmentRejection::JournalOperationIdMismatch);
        }
        if journal.parameters_digest != intent.parameters_digest() {
            return GateDecision::Reject(ContainmentRejection::JournalParametersMismatch);
        }

        let required = match self.policy.required_evidence(intent, &self.policy_digest) {
            Ok(r) => r,
            Err(e) => return GateDecision::Reject(ContainmentRejection::Policy(e.to_string())),
        };

        let mut evidence_refs = Vec::new();

        for req in required {
            match req.evidence_kind {
                EvidenceKindRequirement::WorkerExecution {
                    allowed_modules,
                    allowed_operations,
                    binding,
                } => {
                    let r = match record {
                        Some(r) => r,
                        None => {
                            return GateDecision::Reject(
                                ContainmentRejection::MissingWorkerExecutionRecord,
                            )
                        }
                    };

                    let computed = match r.compute_hash() {
                        Ok(h) => h,
                        Err(_) => {
                            return GateDecision::Reject(ContainmentRejection::RecordHashInvalid {
                                declared: r.record_hash,
                                computed: ContentHash::ZERO,
                            })
                        }
                    };
                    if computed != r.record_hash {
                        return GateDecision::Reject(ContainmentRejection::RecordHashInvalid {
                            declared: r.record_hash,
                            computed,
                        });
                    }

                    if r.record_hash != req.evidence_hash {
                        return GateDecision::Reject(ContainmentRejection::EvidenceHashMismatch {
                            required: req.evidence_hash,
                            found: r.record_hash,
                        });
                    }

                    let stored = match self.evidence.get(&req.evidence_hash) {
                        Some(Evidence::WorkerExecution(s)) => s.clone(),
                        Some(_) => {
                            return GateDecision::Reject(
                                ContainmentRejection::UnsupportedEvidenceKind,
                            )
                        }
                        None => {
                            return GateDecision::Reject(ContainmentRejection::MissingEvidence {
                                hash: req.evidence_hash,
                            })
                        }
                    };

                    if stored.record_hash != req.evidence_hash {
                        return GateDecision::Reject(ContainmentRejection::EvidenceHashMismatch {
                            required: req.evidence_hash,
                            found: stored.record_hash,
                        });
                    }

                    if stored.self_check != arkhe_jules_core::SelfCheckResult::Pass {
                        return GateDecision::Reject(ContainmentRejection::SelfCheckFailed);
                    }

                    match binding {
                        Binding::OperationId => {
                            if !stored.inputs.contains(&intent.operation_id()) {
                                return GateDecision::Reject(
                                    ContainmentRejection::IntentBindingMissing,
                                );
                            }
                        }
                        Binding::AnalysisRecord => {
                            let required_analysis = match intent.analysis_record() {
                                Some(h) => h,
                                None => {
                                    return GateDecision::Reject(
                                        ContainmentRejection::IntentBindingMissing,
                                    )
                                }
                            };
                            if stored.record_hash != required_analysis {
                                return GateDecision::Reject(
                                    ContainmentRejection::IntentBindingMissing,
                                );
                            }
                        }
                    }

                    if !allowed_modules.iter().any(|m| m == &stored.module_id) {
                        return GateDecision::Reject(ContainmentRejection::ModuleNotAllowed {
                            module: stored.module_id.clone(),
                        });
                    }
                    if !allowed_operations.contains(&stored.operation) {
                        return GateDecision::Reject(ContainmentRejection::OperationNotAllowed {
                            operation: stored.operation,
                        });
                    }

                    evidence_refs.push(req.evidence_hash);
                }
                EvidenceKindRequirement::Verification => {
                    match self.evidence.get(&req.evidence_hash) {
                        Some(Evidence::Verification { verified: true, .. }) => {
                            evidence_refs.push(req.evidence_hash);
                        }
                        _ => {
                            return GateDecision::Reject(ContainmentRejection::MissingEvidence {
                                hash: req.evidence_hash,
                            })
                        }
                    }
                }
                EvidenceKindRequirement::Approval { min_signers } => {
                    match self.evidence.get(&req.evidence_hash) {
                        Some(Evidence::Approval { signers, .. }) if signers >= min_signers => {
                            evidence_refs.push(req.evidence_hash);
                        }
                        _ => {
                            return GateDecision::Reject(ContainmentRejection::MissingEvidence {
                                hash: req.evidence_hash,
                            })
                        }
                    }
                }
            }
        }

        GateDecision::Allow { evidence_refs, policy_digest: self.policy_digest }
    }
}
