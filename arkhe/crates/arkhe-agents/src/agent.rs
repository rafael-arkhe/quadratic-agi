use arkhe_core::contracts::ContentHash;

/// Canonical identifier for the invariant this agent enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvariantId(pub u16);

/// Taxonomic family (25 families).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    AccessControl = 1,
    Ledger = 2,
    BusinessLogic = 3,
    PriceOracle = 4,
    InputValidation = 5,
    Arithmetic = 6,
    ExternalCall = 7,
    InitStorageConfig = 8,
    AccountAbstraction = 9,
    Restaking = 10,
    ReentrancyTransient = 11,
    FlashLoans = 12,
    ZkCircuits = 13,
    MevOrdering = 14,
    Intents = 15,
    Liveness = 16,
    AirdropVesting = 17,
    RwaStablecoin = 18,
    Precompiles = 19,
    AiAgentSecurity = 22,
    ModularDa = 23,
    PostQuantum = 24,
    CrossChainRestaking = 25,
}

/// Primary falsification tool (M3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tool {
    Foundry,
    Echidna,
    Medusa,
    Certora,
    Halmos,
    Slither,
    Aderyn,
    Circom,
    Manual,
}

/// Operational severity (M4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Discriminant falsifier pair (M6).
#[derive(Debug, Clone)]
pub struct FalsifierPair {
    pub valid_poc: Poc,
    pub invalid_poc: Poc,
}

#[derive(Debug, Clone)]
pub struct Poc {
    pub input: Vec<u8>,
    pub pre_state: String,
    pub action: String,
    pub expected: String,
    pub poc_hash: ContentHash,
}

/// Execution context observed by the agent.
pub struct AgentContext<'a> {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub target_address: [u8; 20],
    pub calldata: &'a [u8],
    pub storage_snapshot: &'a [u8],
}

/// Evaluation result — decomposable, with provenance (L8).
#[derive(Debug)]
pub enum AgentVerdict {
    Clean {
        invariant_id: InvariantId,
        evidence: Vec<Evidence>,
        tool_used: Tool,
        evaluated_at: u64,
    },
    Violated {
        invariant_id: InvariantId,
        violation: Violation,
        evidence: Vec<Evidence>,
        tool_used: Tool,
        severity: Severity,
        evaluated_at: u64,
    },
    NotApplicable {
        invariant_id: InvariantId,
        reason: &'static str,
    },
    NotMeasured {
        invariant_id: InvariantId,
        reason: &'static str,
    },
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub sub_invariant: SubInvariant,
    pub poc_hash: ContentHash,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubInvariant {
    Pre,
    Step,
    Post,
    Neg,
    Comp,
    Atomic,
    Temporal,
    Aggregate,
}

#[derive(Debug, Clone)]
pub struct Evidence {
    pub kind: &'static str,
    pub digest: ContentHash,
}

/// The closed trait. An invariant that does not implement it is not an agent.
pub trait InvariantAgent {
    fn id(&self) -> InvariantId;
    fn family(&self) -> Family;
    fn severity(&self) -> Severity;
    fn primary_tool(&self) -> Tool;
    fn falsifiers(&self) -> &FalsifierPair;
    fn decay_review(&self) -> u64; // Unix timestamp

    /// Evaluates the context. Must emit provenance in all branches.
    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict;

    /// Checks if the agent is fresh (M8). A STALE agent does not run.
    fn is_fresh(&self, now: u64) -> bool {
        now <= self.decay_review()
    }
}
