//! Verificação de artefactos e assinaturas.

pub mod eval;
pub mod gguf;

pub use arkhe_verify_primitives::{
    blake3_bytes, decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError,
    Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy,
    RECEIPT_ENVELOPE_VERSION_V1,
};
pub use eval::{AgentCoverage, CompositionResult, EvalVerdict};
pub use gguf::GgufAttestation;
