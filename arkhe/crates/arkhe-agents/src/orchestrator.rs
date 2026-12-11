use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::agent::{AgentContext, AgentVerdict, InvariantAgent, Tool};
use crate::composite::CompositeAgent;

pub struct Budget {
    pub max_wall_time: Duration,
    pub per_archetype: HashMap<Tool, Duration>,
}

impl Budget {
    /// Fail-closed: retorna `true` apenas se houver orçamento global (> 0)
    /// e orçamento explícito (> 0) alocado para `tool`.
    pub fn has_for(&self, tool: Tool) -> bool {
        self.has_remaining(tool, Duration::ZERO, Duration::ZERO)
    }

    /// Verifica se ainda existe orçamento disponível para `tool` dado o tempo
    /// total já consumido e o tempo já consumido pela ferramenta.
    pub fn has_remaining(&self, tool: Tool, total_spent: Duration, tool_spent: Duration) -> bool {
        if self.max_wall_time.is_zero() || total_spent >= self.max_wall_time {
            return false;
        }
        let Some(tool_limit) = self.per_archetype.get(&tool) else {
            return false;
        };
        !tool_limit.is_zero() && tool_spent < *tool_limit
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

        // 3. Execution with real wall-time and per-tool budget accounting
        let mut verdicts = Vec::new();
        let mut total_spent = Duration::ZERO;
        let mut spent_per_tool: HashMap<Tool, Duration> = HashMap::new();

        for agent in sorted {
            let tool = agent.primary_tool();
            let tool_spent = spent_per_tool.get(&tool).copied().unwrap_or(Duration::ZERO);
            if !self.budget.has_remaining(tool, total_spent, tool_spent) {
                continue;
            }
            let started = Instant::now();
            let verdict = agent.evaluate(ctx);
            let elapsed = started.elapsed();
            total_spent = total_spent.saturating_add(elapsed);
            let entry = spent_per_tool.entry(tool).or_insert(Duration::ZERO);
            *entry = entry.saturating_add(elapsed);
            verdicts.push(verdict);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_has_for_enforces_wall_time_and_per_tool_limits() {
        let mut per_archetype = HashMap::new();
        per_archetype.insert(Tool::Foundry, Duration::from_secs(5));
        per_archetype.insert(Tool::Echidna, Duration::ZERO);

        let budget = Budget {
            max_wall_time: Duration::from_secs(10),
            per_archetype,
        };

        assert!(budget.has_for(Tool::Foundry));
        assert!(!budget.has_for(Tool::Echidna));
        assert!(!budget.has_for(Tool::Halmos));

        assert!(!budget.has_remaining(Tool::Foundry, Duration::from_secs(10), Duration::ZERO));
        assert!(!budget.has_remaining(
            Tool::Foundry,
            Duration::from_secs(1),
            Duration::from_secs(5)
        ));
        assert!(budget.has_remaining(
            Tool::Foundry,
            Duration::from_secs(1),
            Duration::from_secs(4)
        ));

        let zero_wall = Budget {
            max_wall_time: Duration::ZERO,
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(5))]),
        };
        assert!(!zero_wall.has_for(Tool::Foundry));
    }
}
