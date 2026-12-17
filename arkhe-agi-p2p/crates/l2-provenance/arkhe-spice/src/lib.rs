pub mod inference_chain;
pub mod tee;
pub mod zkml;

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
#[cfg(feature = "zkml-halo2")]
pub use zkml::{Halo2CeremonySrs, Halo2ModelRegistry, Halo2ZkmlBackend};
#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub use zkml::Risc0ZkmlBackend;
pub use zkml::{
    FailClosedZkmlBackend, ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier, HALO2_IPA_PROOF_SYSTEM,
    HALO2_PROOF_SYSTEM, LEGACY_HALO2_KZG_PROOF_SYSTEM, RISC0_PROOF_SYSTEM,
};
