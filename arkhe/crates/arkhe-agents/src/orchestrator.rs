use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arkhe_wormgraph::{
    spawn_ephemeral_isolated_client, EvidentialError, EvidentialLogClient, FailClosedErrorClient,
};

use crate::agent::{AgentContext, AgentVerdict, InvariantAgent, Tool};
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
        let evidential_client = spawn_ephemeral_isolated_client()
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
