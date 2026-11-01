use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub voter_id: String,
    pub proposal_id: Digest32,
    pub approve: bool,
    pub round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BftRoundState {
    InProgress,
    FinalizedCommit,
    FinalizedReject,
    Timeout,
}

pub struct BftConsensusSimulator {
    pub total_nodes: usize,
    pub byzantine_nodes: usize,
    pub votes: Vec<BftVote>,
}

impl BftConsensusSimulator {
    pub fn new(total_nodes: usize, byzantine_nodes: usize) -> Self {
        Self {
            total_nodes,
            byzantine_nodes,
            votes: Vec::new(),
        }
    }

    pub fn cast_vote(&mut self, vote: BftVote) {
        self.votes.push(vote);
    }

    /// Evaluates BFT 2/3+ quorum.
    /// In OpenCLAW-P2P: 20 nodes with up to 20% byzantine nodes (4 byzantine nodes).
    /// Supermajority required: ceil(2 * 20 / 3) = 14 votes.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32) -> BftRoundState {
        let quorum = ((2.0 * self.total_nodes as f64) / 3.0).ceil() as usize;
        let matching_votes: Vec<&BftVote> = self
            .votes
            .iter()
            .filter(|v| v.proposal_id == *proposal_id)
            .collect();

        let approves = matching_votes.iter().filter(|v| v.approve).count();
        let rejects = matching_votes.iter().filter(|v| !v.approve).count();

        if approves >= quorum {
            BftRoundState::FinalizedCommit
        } else if rejects >= quorum {
            BftRoundState::FinalizedReject
        } else if matching_votes.len() >= self.total_nodes {
            BftRoundState::Timeout
        } else {
            BftRoundState::InProgress
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bft_20_nodes_20_percent_byzantine() {
        let mut sim = BftConsensusSimulator::new(20, 4);
        let prop = arkhe_core::hash_blake3(b"proposal_weights_update");

        // 14 honest nodes vote approve (reaching 2/3 quorum = 14)
        for i in 0..14 {
            sim.cast_vote(BftVote {
                voter_id: format!("node_{}", i),
                proposal_id: prop,
                approve: true,
                round: 1,
            });
        }

        // 4 byzantine nodes vote reject
        for i in 14..18 {
            sim.cast_vote(BftVote {
                voter_id: format!("byzantine_{}", i),
                proposal_id: prop,
                approve: false,
                round: 1,
            });
        }

        let state = sim.evaluate_proposal(&prop);
        assert_eq!(state, BftRoundState::FinalizedCommit);
    }
}
