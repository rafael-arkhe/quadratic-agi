pub mod inference_chain;
pub mod tee;
pub mod zkml;

#[cfg(feature = "zkml-halo2")]
pub use halo2_axiom;
pub use inference_chain::{
    InferenceChain, InferenceChainError, InferenceInclusionProof, InferenceStepNode,
    MerkleProofStep, SiblingSide,
};
pub use tee::{
    derive_tdx_report_data, verify_tdx_quote_offline, AllowedTdxMeasurement, Digest48,
    EmbeddedDcapCollateral, OfflineTdxVerification, OfflineTeeVerificationError, TcbPolicy,
    TdxMeasurementAllowlist, TeeQuote, INTEL_TDX_VENDOR,
};
#[cfg(not(target_arch = "wasm32"))]
pub use tee::{
    evaluate_verification_policies, CollateralPolicy, TeeQuoteVerifier, TeeVerificationError,
    TeeVerifierBackend, TeeVerifierConfig, VerifiedTeeAttestation,
};
#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
pub use zkml::CompositeZkmlBackend;
#[cfg(feature = "zkml-halo2")]
pub use zkml::{
    encode_halo2_kzg_v3_proof, halo2_public_instances, Halo2CeremonySrs, Halo2ModelArtifact,
    Halo2ModelRegistry, Halo2VerifiedArtifact, Halo2ZkmlBackend, HALO2_KZG_MAGIC_V3, MAX_HALO2_K,
    MAX_HALO2_PROOF_BYTES, MAX_HALO2_SRS_BYTES, MAX_HALO2_VK_BYTES,
};
pub use zkml::{
    FailClosedZkmlBackend, ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier, HALO2_IPA_PROOF_SYSTEM,
    HALO2_PROOF_SYSTEM, LEGACY_HALO2_KZG_PROOF_SYSTEM, RISC0_PROOF_SYSTEM,
};
#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub use zkml::{Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal};
