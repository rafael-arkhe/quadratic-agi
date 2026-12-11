use crate::agent::{
    AgentContext, AgentVerdict, Evidence, FalsifierPair, Family, InvariantAgent, InvariantId,
    Severity, SubInvariant, Tool, Violation,
};
use arkhe_core::contracts::ContentHash;

fn blake3_digest(data: &[u8]) -> ContentHash {
    ContentHash::blake3(data)
}

// ---------------------------------------------------------
// 1. SignatureContextAgent (INV_BB_01)
// ---------------------------------------------------------

pub struct SignatureContextAgent {
    falsifiers: FalsifierPair,
    pub authorized_services: Vec<[u8; 20]>,
    pub allowed_recipients: Vec<[u8; 20]>,
}

impl SignatureContextAgent {
    pub fn new(
        falsifiers: FalsifierPair,
        authorized_services: Vec<[u8; 20]>,
        allowed_recipients: Vec<[u8; 20]>,
    ) -> Self {
        Self {
            falsifiers,
            authorized_services,
            allowed_recipients,
        }
    }
}

impl InvariantAgent for SignatureContextAgent {
    fn id(&self) -> InvariantId {
        InvariantId(1)
    }
    fn family(&self) -> Family {
        Family::AccessControl
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Manual
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600 // 2027-01-01
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        // Mock identifying the service and recipient
        let service = ctx.target_address;
        if !self.authorized_services.contains(&service) {
            return AgentVerdict::NotApplicable {
                invariant_id: self.id(),
                reason: "requester not in authorized services",
            };
        }

        // Mock extracting recipient (just using target_address for this mock)
        let recipient = ctx.target_address;
        if !self.allowed_recipients.contains(&recipient) {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: "recipient in allowlist".into(),
                    actual: format!("{:?}", recipient),
                },
                evidence: vec![Evidence {
                    kind: "calldata",
                    digest: blake3_digest(ctx.calldata),
                }],
                tool_used: Tool::Manual,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "calldata",
                digest: blake3_digest(ctx.calldata),
            }],
            tool_used: Tool::Manual,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// ---------------------------------------------------------
// 2. DvnThresholdAgent (INV_BB_11)
// ---------------------------------------------------------

pub struct DvnThresholdAgent {
    falsifiers: FalsifierPair,
    pub min_dvn_count: u8,
    pub route_threshold: u128,
}

impl DvnThresholdAgent {
    pub fn new(falsifiers: FalsifierPair, min_dvn_count: u8, route_threshold: u128) -> Self {
        Self {
            falsifiers,
            min_dvn_count,
            route_threshold,
        }
    }
}

impl InvariantAgent for DvnThresholdAgent {
    fn id(&self) -> InvariantId {
        InvariantId(11)
    }
    fn family(&self) -> Family {
        Family::BusinessLogic
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Echidna
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        // Mock extraction
        let value: u128 = 0; // In reality, extract from calldata
        let cfg_required_dvn_count = 1; // Mock config count
        let cfg_digest = blake3_digest(b"mock_config");

        if value < self.route_threshold {
            return AgentVerdict::NotApplicable {
                invariant_id: self.id(),
                reason: "below route threshold",
            };
        }

        if cfg_required_dvn_count < self.min_dvn_count {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Post,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: format!("required_dvn_count >= {}", self.min_dvn_count),
                    actual: format!("required_dvn_count = {}", cfg_required_dvn_count),
                },
                evidence: vec![Evidence {
                    kind: "dvn_config",
                    digest: cfg_digest,
                }],
                tool_used: Tool::Echidna,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }
        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "dvn_config",
                digest: cfg_digest,
            }],
            tool_used: Tool::Echidna,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// ---------------------------------------------------------
// 3. GovernanceTimelockAgent (INV_BB_16)
// ---------------------------------------------------------

pub struct GovernanceTimelockAgent {
    falsifiers: FalsifierPair,
    pub min_delay: u64,
}

impl GovernanceTimelockAgent {
    pub fn new(falsifiers: FalsifierPair, min_delay: u64) -> Self {
        Self {
            falsifiers,
            min_delay,
        }
    }
}

impl InvariantAgent for GovernanceTimelockAgent {
    fn id(&self) -> InvariantId {
        InvariantId(16)
    }
    fn family(&self) -> Family {
        Family::BusinessLogic
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Foundry
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        // Mock timings
        let sched = 100;
        let exec = 100; // Violates both min_delay and exact match

        let power_digest = blake3_digest(b"mock_voting_power");

        if exec < sched + self.min_delay {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Temporal,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: format!("exec >= sched + {}", self.min_delay),
                    actual: format!("exec = {}, sched = {}", exec, sched),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        if exec == sched {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Comp,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: "exec != sched".into(),
                    actual: format!("exec = sched = {}", exec),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "voting_power",
                digest: power_digest,
            }],
            tool_used: Tool::Foundry,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// ---------------------------------------------------------
// 4. AgentActionScopeAgent (INV_BB_107)
// ---------------------------------------------------------

#[derive(PartialEq)]
pub enum Target {
    Wildcard,
    Specific([u8; 20]),
}

pub struct AgentActionScopeAgent {
    falsifiers: FalsifierPair,
    pub max_value: u128,
    pub max_actions_per_block: u32,
}

impl AgentActionScopeAgent {
    pub fn new(falsifiers: FalsifierPair, max_value: u128, max_actions_per_block: u32) -> Self {
        Self {
            falsifiers,
            max_value,
            max_actions_per_block,
        }
    }
}

impl InvariantAgent for AgentActionScopeAgent {
    fn id(&self) -> InvariantId {
        InvariantId(107)
    }
    fn family(&self) -> Family {
        Family::AiAgentSecurity
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Foundry
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_793_385_600 // 2027-04-30
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        // Mock scope
        let scope_target = Target::Wildcard; // Will trigger violation
        let scope_value_limit = 1000;

        if scope_target == Target::Wildcard {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: "target != *".into(),
                    actual: "target = *".into(),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        if scope_value_limit > self.max_value {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Post,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: format!("value_limit <= {}", self.max_value),
                    actual: format!("value_limit = {}", scope_value_limit),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }
        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![],
            tool_used: Tool::Foundry,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// ---------------------------------------------------------
// 5. HybridSignatureAgent (INV_BB_114)
// ---------------------------------------------------------

pub struct HybridSignatureAgent {
    falsifiers: FalsifierPair,
}

impl HybridSignatureAgent {
    pub fn new(falsifiers: FalsifierPair) -> Self {
        Self { falsifiers }
    }
}

impl InvariantAgent for HybridSignatureAgent {
    fn id(&self) -> InvariantId {
        InvariantId(114)
    }
    fn family(&self) -> Family {
        Family::PostQuantum
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Halmos
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_793_385_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        // Mock dual signatures
        let classical = Some(vec![1, 2, 3]);
        let pqc: Option<Vec<u8>> = None; // Missing PQC signature

        if classical.is_none() || pqc.is_none() {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: "both signatures present".into(),
                    actual: "one signature missing".into(),
                },
                evidence: vec![],
                tool_used: Tool::Halmos,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        // Mock verification
        let c_ok = true;
        let p_ok = false;
        if !(c_ok && p_ok) {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Step,
                    poc_hash: blake3_digest(ctx.calldata),
                    expected: "both verify".into(),
                    actual: format!("classical={}, pqc={}", c_ok, p_ok),
                },
                evidence: vec![],
                tool_used: Tool::Halmos,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }
        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![],
            tool_used: Tool::Halmos,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Poc;

    fn sample_falsifiers() -> FalsifierPair {
        let poc = Poc {
            input: vec![1, 2, 3],
            pre_state: "init".into(),
            action: "call".into(),
            expected: "ok".into(),
            poc_hash: blake3_digest(b"poc"),
        };
        FalsifierPair {
            valid_poc: poc.clone(),
            invalid_poc: poc,
        }
    }

    #[test]
    fn archetypes_emit_real_non_zero_blake3_digests() {
        let target = [0xAA; 20];
        let agent = SignatureContextAgent::new(sample_falsifiers(), vec![target], vec![target]);
        let ctx = AgentContext {
            chain_id: 1,
            block_number: 1,
            block_timestamp: 1_700_000_000,
            target_address: target,
            calldata: b"abc",
            storage_snapshot: b"",
        };
        match agent.evaluate(&ctx) {
            AgentVerdict::Clean { evidence, .. } => {
                assert_eq!(evidence.len(), 1);
                assert_ne!(evidence[0].digest.0, [0u8; 32]);
                assert_eq!(evidence[0].digest, ContentHash::blake3(b"abc"));
            }
            _ => panic!("expected Clean verdict"),
        }
    }
}
