use std::collections::HashMap;
use std::time::Duration;

use crate::agent::{AgentContext, AgentVerdict, InvariantAgent, Severity, Tool};
use crate::composite::CompositeAgent;

pub struct Budget {
    pub max_wall_time: Duration,
    pub per_archetype: HashMap<Tool, Duration>,
}

impl Budget {
    pub fn has_for(&self, _tool: Tool) -> bool {
        // Dummy implementation for now
        true
    }
}

pub struct AgentOrchestrator {
    pub agents: Vec<Box<dyn InvariantAgent>>,
    pub compositions: Vec<CompositeAgent>,
    pub budget: Budget,
}

pub struct OrchestratorReport {
    pub verdicts: Vec<AgentVerdict>,
}

impl OrchestratorReport {
    pub fn from_verdicts(verdicts: Vec<AgentVerdict>) -> Self {
        Self { verdicts }
    }
}

impl AgentOrchestrator {
    pub fn run(&self, ctx: &AgentContext, now: u64) -> OrchestratorReport {
        // 1. Freshness filter
        let fresh_agents: Vec<&dyn InvariantAgent> = self
            .agents
            .iter()
            .map(|a| a.as_ref())
            .filter(|a| a.is_fresh(now))
            .collect();

        // 2. Sort by severity (descending)
        let mut sorted = fresh_agents;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.severity()));

        // 3. Execution with budget
        let mut verdicts = Vec::new();
        for agent in sorted {
            if !self.budget.has_for(agent.primary_tool()) {
                continue;
            }
            verdicts.push(agent.evaluate(ctx));
        }

        // 4. Composition M7
        for comp in &self.compositions {
            if let Some(v) = comp.evaluate_if_both_present(&verdicts, ctx) {
                verdicts.push(v);
            }
        }

        // 5. Conflict resolution + provenance
        OrchestratorReport::from_verdicts(verdicts)
    }
}
