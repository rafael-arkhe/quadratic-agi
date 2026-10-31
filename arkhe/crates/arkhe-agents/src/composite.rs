use crate::agent::{AgentContext, AgentVerdict, InvariantId, SubInvariant, Violation};

pub enum CompositionProperty {
    /// I_A ∧ I_B → I_A∘B (implication)
    Implication,
    /// ¬(I_A ∧ I_B) → ¬I_A ∨ ¬I_B (contrapositive)
    Contrapositive,
    /// I_A∘B preserves conjunction
    Preservation,
}

pub struct CompositeAgent {
    pub a: InvariantId,
    pub b: InvariantId,
    pub id: InvariantId,
    pub property: CompositionProperty,
}

impl CompositeAgent {
    pub fn new(
        a: InvariantId,
        b: InvariantId,
        id: InvariantId,
        property: CompositionProperty,
    ) -> Self {
        Self { a, b, id, property }
    }

    pub fn evaluate_if_both_present(
        &self,
        verdicts: &[AgentVerdict],
        ctx: &AgentContext,
    ) -> Option<AgentVerdict> {
        let mut va = None;
        let mut vb = None;

        for v in verdicts {
            match v {
                AgentVerdict::Clean { invariant_id, .. }
                | AgentVerdict::Violated { invariant_id, .. }
                | AgentVerdict::NotApplicable { invariant_id, .. }
                | AgentVerdict::NotMeasured { invariant_id, .. } => {
                    if *invariant_id == self.a {
                        va = Some(v);
                    } else if *invariant_id == self.b {
                        vb = Some(v);
                    }
                }
            }
        }

        if let (Some(va), Some(vb)) = (va, vb) {
            Some(self.evaluate(va, vb, ctx))
        } else {
            None
        }
    }

    fn property_holds(&self, _ctx: &AgentContext) -> bool {
        // Evaluate the composition property dynamically in the future.
        // For now, return true.
        true
    }

    pub fn evaluate(
        &self,
        va: &AgentVerdict,
        vb: &AgentVerdict,
        ctx: &AgentContext,
    ) -> AgentVerdict {
        match (va, vb) {
            (AgentVerdict::Clean { .. }, AgentVerdict::Clean { .. }) => {
                if self.property_holds(ctx) {
                    AgentVerdict::Clean {
                        invariant_id: self.id,
                        evidence: vec![],
                        tool_used: crate::agent::Tool::Foundry,
                        evaluated_at: ctx.block_timestamp,
                    }
                } else {
                    AgentVerdict::Violated {
                        invariant_id: self.id,
                        violation: Violation {
                            sub_invariant: SubInvariant::Comp,
                            poc_hash: arkhe_core::contracts::ContentHash([0; 32]), // Dummy hash
                            expected: "Composition holds".into(),
                            actual: "Composition failed".into(),
                        },
                        evidence: vec![],
                        tool_used: crate::agent::Tool::Foundry,
                        severity: crate::agent::Severity::Critical,
                        evaluated_at: ctx.block_timestamp,
                    }
                }
            }
            (
                AgentVerdict::Violated {
                    violation: v,
                    severity,
                    ..
                },
                _,
            )
            | (
                _,
                AgentVerdict::Violated {
                    violation: v,
                    severity,
                    ..
                },
            ) => AgentVerdict::Violated {
                invariant_id: self.id,
                violation: v.clone(),
                evidence: vec![],
                tool_used: crate::agent::Tool::Foundry,
                severity: *severity,
                evaluated_at: ctx.block_timestamp,
            },
            _ => AgentVerdict::NotMeasured {
                invariant_id: self.id,
                reason:
                    "One or both underlying agents were not measured cleanly or cleanly violated",
            },
        }
    }
}
