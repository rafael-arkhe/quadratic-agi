use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// TEE Attestation Quote (e.g. Intel SGX / AMD SEV-SNP / NVIDIA H100 CC).
/// Provides hardware acceleration (~7% overhead) but introduces vendor trust assumptions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeQuote {
    pub vendor: String, // e.g., "Intel-SGX", "AMD-SEV-SNP"
    pub enclave_measurement: Digest32,
    pub report_data: Digest32, // binds to inference_root or input/output
    pub raw_quote: Vec<u8>,
}

pub struct TeeQuoteVerifier;

impl TeeQuoteVerifier {
    pub fn verify_quote(quote: &TeeQuote, expected_report_data: &Digest32) -> bool {
        if quote.report_data != *expected_report_data {
            return false;
        }
        !quote.raw_quote.is_empty() && quote.raw_quote.starts_with(b"TEE-QUOTE:")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tee_verify() {
        let rep = arkhe_core::hash_blake3(b"inference_root_value");
        let quote = TeeQuote {
            vendor: "AMD-SEV-SNP".into(),
            enclave_measurement: arkhe_core::hash_blake3(b"vllm_container"),
            report_data: rep,
            raw_quote: b"TEE-QUOTE:SEV-SNP-VALIDATED".to_vec(),
        };
        assert!(TeeQuoteVerifier::verify_quote(&quote, &rep));
        assert!(!TeeQuoteVerifier::verify_quote(&quote, &Digest32::ZERO));
    }
}
