use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_wormgraph::{
    spawn_ephemeral_isolated_client, AnchorPolicy, EvidentialError, EvidentialLogClient,
    FailClosedErrorClient,
};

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
    evidential_client: Arc<dyn EvidentialLogClient>,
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
    pub fn new(
        agents: Vec<Box<dyn InvariantAgent>>,
        compositions: Vec<CompositeAgent>,
        budget: Budget,
    ) -> Self {
        Self::with_anchor_policy(agents, compositions, budget, AnchorPolicy::default())
    }

    pub fn with_anchor_policy(
        agents: Vec<Box<dyn InvariantAgent>>,
        compositions: Vec<CompositeAgent>,
        budget: Budget,
        anchor_policy: AnchorPolicy,
    ) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client(anchor_policy)
            .unwrap_or_else(|e| Arc::new(FailClosedErrorClient::new(e.to_string())));
        Self::with_evidential_client(agents, compositions, budget, evidential_client)
    }

    pub fn with_evidential_client(
        agents: Vec<Box<dyn InvariantAgent>>,
        compositions: Vec<CompositeAgent>,
        budget: Budget,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            agents,
            compositions,
            budget,
            evidential_client,
        }
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Runs all fresh invariant agents and records the resulting verdicts to the
    /// isolated evidential daemon in fail-closed mode.
    pub fn try_run(
        &self,
        ctx: &AgentContext,
        now: u64,
    ) -> Result<OrchestratorReport, EvidentialError> {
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

        // 5. Conflict resolution + fail-closed evidential provenance
        let payload = serde_json::to_vec(&serde_json::json!({
            "kind": "orchestrator.run",
            "timestamp": now,
            "verdict_count": verdicts.len(),
            "verdicts": verdicts.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>(),
        }))
        .map_err(|e| EvidentialError::Serialization(e.to_string()))?;

        self.evidential_client.append(payload, now)?;

        Ok(OrchestratorReport::from_verdicts(verdicts))
    }

    pub fn run(&self, ctx: &AgentContext, now: u64) -> Result<OrchestratorReport, EvidentialError> {
        self.try_run(ctx, now)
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
