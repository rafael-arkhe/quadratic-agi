use arkhe_core::Digest32;
use serde::Serialize;

pub mod bft;
pub mod gate;
pub mod proposal;
pub mod registry;
pub mod reputation;

pub use bft::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, EquivocationProof, QuorumCertificate,
    ValidatorSet,
};
pub use gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError,
    HumanQuorumAttestation, HUMAN_QUORUM_DOMAIN,
};
pub use proposal::{
    ProposalScope, ProposalTargetMetadata, ProposalVerdict, ScopeClassificationError,
    ScopeClassifier, SelfImprovementProposal, PROPOSAL_HASH_DOMAIN,
};
pub use registry::{
    GovernanceRegistry, GovernanceRegistryStore, RegistryError, RegistryHumanSignature,
    GOVERNANCE_REGISTRY_DOMAIN,
};
pub use reputation::{
    AgentReputation, AgentReputationTracker, ReputationCheckpoint, ReputationError,
    COLD_START_REPUTATION_BPS, MAX_REPUTATION_BPS, REPUTATION_CHECKPOINT_DOMAIN,
};

fn ensure_integer_only_json(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            Ok(())
        }
        serde_json::Value::Number(n) => {
            if n.is_u64() || n.is_i64() {
                Ok(())
            } else {
                Err("floating point values are forbidden in canonical CBOR".to_string())
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                ensure_integer_only_json(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                ensure_integer_only_json(v)?;
            }
            Ok(())
        }
    }
}

/// Encodes `value` using `arkhe-core` AKG-CBOR-v1 canonical CBOR, rejecting any float fields.
pub(crate) fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let json_val = serde_json::to_value(value).map_err(|e| e.to_string())?;
    ensure_integer_only_json(&json_val)?;
    Ok(arkhe_core::canonical::encode_value(&json_val))
}

/// Computes a domain-separated BLAKE3 digest over `arkhe-core` canonical CBOR bytes.
pub(crate) fn canonical_hash_domain<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<Digest32, String> {
    let encoded = to_canonical_cbor(value)?;
    Ok(Digest32::blake3(domain.as_bytes(), &encoded))
}
