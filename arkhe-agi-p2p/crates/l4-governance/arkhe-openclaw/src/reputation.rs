use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentReputation {
    pub agent_id: String,
    pub successful_inferences: u64,
    pub disputed_inferences: u64,
    pub reputation_score: f64, // bounded [0.0, 1.0]
}

impl AgentReputation {
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            reputation_score: 1.0,
        }
    }

    pub fn record_success(&mut self) {
        self.successful_inferences += 1;
        self.update_score();
    }

    pub fn record_dispute(&mut self) {
        self.disputed_inferences += 1;
        self.update_score();
    }

    fn update_score(&mut self) {
        let total = self.successful_inferences + (self.disputed_inferences * 5);
        if total == 0 {
            self.reputation_score = 1.0;
        } else {
            self.reputation_score = self.successful_inferences as f64 / total as f64;
        }
    }
}

pub struct AgentReputationTracker {
    reputations: HashMap<String, AgentReputation>,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self {
            reputations: HashMap::new(),
        }
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn get_or_register(&mut self, agent_id: &str) -> &mut AgentReputation {
        self.reputations
            .entry(agent_id.to_string())
            .or_insert_with(|| AgentReputation::new(agent_id.to_string()))
    }
}

impl Default for AgentReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reputation() {
        let mut tracker = AgentReputationTracker::new();
        let rep = tracker.get_or_register("agent-007");
        rep.record_success();
        assert_eq!(rep.reputation_score, 1.0);
        rep.record_dispute();
        assert!(rep.reputation_score < 1.0);
    }
}
