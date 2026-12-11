use arkhe_core::contracts::ContentHash;

use crate::agent::{AgentContext, AgentVerdict, Evidence, InvariantId, SubInvariant, Violation};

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

    fn has_valid_evidence(evidence: &[Evidence]) -> bool {
        !evidence.is_empty()
            && evidence
                .iter()
                .all(|e| !e.kind.is_empty() && e.digest.0 != [0u8; 32])
    }

    fn composition_digest(
        &self,
        va_evidence: &[Evidence],
        vb_evidence: &[Evidence],
        ctx: &AgentContext,
    ) -> ContentHash {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"arkhe:composite:v1");
        buf.extend_from_slice(&self.id.0.to_le_bytes());
        buf.extend_from_slice(&self.a.0.to_le_bytes());
        buf.extend_from_slice(&self.b.0.to_le_bytes());
        buf.extend_from_slice(&ctx.block_timestamp.to_le_bytes());
        for e in va_evidence.iter().chain(vb_evidence.iter()) {
            buf.extend_from_slice(e.kind.as_bytes());
            buf.extend_from_slice(&e.digest.0);
        }
        buf.extend_from_slice(ctx.calldata);
        buf.extend_from_slice(ctx.storage_snapshot);
        ContentHash::blake3(&buf)
    }

    /// Avaliação fail-closed da propriedade de composição:
    /// nunca retorna `true` sem evidências não-vazias e não-zeradas de ambos os agentes
    /// e contexto de execução válido.
    pub fn property_holds(
        &self,
        va_evidence: &[Evidence],
        vb_evidence: &[Evidence],
        ctx: &AgentContext,
    ) -> bool {
        if !Self::has_valid_evidence(va_evidence) || !Self::has_valid_evidence(vb_evidence) {
            return false;
        }
        if ctx.block_timestamp == 0 {
            return false;
        }
        if ctx.calldata.is_empty() && ctx.storage_snapshot.is_empty() {
            return false;
        }

        match self.property {
            CompositionProperty::Implication
            | CompositionProperty::Contrapositive
            | CompositionProperty::Preservation => true,
        }
    }

    pub fn evaluate(
        &self,
        va: &AgentVerdict,
        vb: &AgentVerdict,
        ctx: &AgentContext,
    ) -> AgentVerdict {
        match (va, vb) {
            (
                AgentVerdict::Clean {
                    evidence: ev_a,
                    evaluated_at: ts_a,
                    ..
                },
                AgentVerdict::Clean {
                    evidence: ev_b,
                    evaluated_at: ts_b,
                    ..
                },
            ) => {
                let timestamps_valid = *ts_a <= ctx.block_timestamp && *ts_b <= ctx.block_timestamp;
                if timestamps_valid && self.property_holds(ev_a, ev_b, ctx) {
                    let mut composed_evidence = Vec::with_capacity(ev_a.len() + ev_b.len() + 1);
                    composed_evidence.extend_from_slice(ev_a);
                    composed_evidence.extend_from_slice(ev_b);
                    composed_evidence.push(Evidence {
                        kind: "composition_digest",
                        digest: self.composition_digest(ev_a, ev_b, ctx),
                    });

                    AgentVerdict::Clean {
                        invariant_id: self.id,
                        evidence: composed_evidence,
                        tool_used: crate::agent::Tool::Foundry,
                        evaluated_at: ctx.block_timestamp,
                    }
                } else {
                    AgentVerdict::Violated {
                        invariant_id: self.id,
                        violation: Violation {
                            sub_invariant: SubInvariant::Comp,
                            poc_hash: self.composition_digest(ev_a, ev_b, ctx),
                            expected: "Composition holds with valid non-zero evidence".into(),
                            actual: "Composition failed: missing or invalid evidence/context"
                                .into(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Tool;

    fn sample_ctx<'a>(calldata: &'a [u8], timestamp: u64) -> AgentContext<'a> {
        AgentContext {
            chain_id: 1,
            block_number: 100,
            block_timestamp: timestamp,
            target_address: [1u8; 20],
            calldata,
            storage_snapshot: b"snap",
        }
    }

    #[test]
    fn property_holds_rejects_empty_or_zero_evidence() {
        let comp = CompositeAgent::new(
            InvariantId(1),
            InvariantId(2),
            InvariantId(100),
            CompositionProperty::Implication,
        );
        let ctx = sample_ctx(b"payload", 1_700_000_000);
        let valid_ev = vec![Evidence {
            kind: "calldata",
            digest: ContentHash::blake3(b"payload"),
        }];
        let zero_ev = vec![Evidence {
            kind: "calldata",
            digest: ContentHash([0u8; 32]),
        }];

        assert!(!comp.property_holds(&[], &valid_ev, &ctx));
        assert!(!comp.property_holds(&valid_ev, &[], &ctx));
        assert!(!comp.property_holds(&zero_ev, &valid_ev, &ctx));
        assert!(comp.property_holds(&valid_ev, &valid_ev, &ctx));
    }

    #[test]
    fn evaluate_fails_closed_without_evidence_and_passes_with_valid_evidence() {
        let comp = CompositeAgent::new(
            InvariantId(1),
            InvariantId(2),
            InvariantId(100),
            CompositionProperty::Preservation,
        );
        let ctx = sample_ctx(b"payload", 1_700_000_000);

        let clean_empty_a = AgentVerdict::Clean {
            invariant_id: InvariantId(1),
            evidence: vec![],
            tool_used: Tool::Foundry,
            evaluated_at: 1_700_000_000,
        };
        let clean_empty_b = AgentVerdict::Clean {
            invariant_id: InvariantId(2),
            evidence: vec![],
            tool_used: Tool::Foundry,
            evaluated_at: 1_700_000_000,
        };
        assert!(matches!(
            comp.evaluate(&clean_empty_a, &clean_empty_b, &ctx),
            AgentVerdict::Violated { .. }
        ));

        let clean_valid_a = AgentVerdict::Clean {
            invariant_id: InvariantId(1),
            evidence: vec![Evidence {
                kind: "calldata",
                digest: ContentHash::blake3(b"a"),
            }],
            tool_used: Tool::Foundry,
            evaluated_at: 1_700_000_000,
        };
        let clean_valid_b = AgentVerdict::Clean {
            invariant_id: InvariantId(2),
            evidence: vec![Evidence {
                kind: "calldata",
                digest: ContentHash::blake3(b"b"),
            }],
            tool_used: Tool::Foundry,
            evaluated_at: 1_700_000_000,
        };
        match comp.evaluate(&clean_valid_a, &clean_valid_b, &ctx) {
            AgentVerdict::Clean { evidence, .. } => {
                assert_eq!(evidence.len(), 3);
                assert!(evidence.iter().all(|e| e.digest.0 != [0u8; 32]));
            }
            _ => panic!("expected Clean verdict when both agents supply valid evidence"),
        }
    }
}
