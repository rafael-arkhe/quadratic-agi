pub mod bft;
pub mod gate;
pub mod proposal;
pub mod reputation;

pub use bft::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, EquivocationProof, QuorumCertificate,
    ValidatorSet,
};
pub use gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError, HumanQuorumAttestation,
};
pub use proposal::{ProposalScope, ProposalVerdict, SelfImprovementProposal};
pub use reputation::{
    AgentReputation, AgentReputationTracker, RegistrationProof, ReputationError, DEFAULT_MIN_BOND,
    INITIAL_REPUTATION_BPS, MAX_REPUTATION_BPS, MIN_BURN_IN_INFERENCES,
};
