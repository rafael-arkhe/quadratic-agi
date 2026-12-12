use std::time::Duration;

use arkhe_core::Digest32;
use arkhe_tee::{
    derive_report_data, parse_tdx_quote, CollateralSource, CollateralValidity, Digest48,
    QuoteVerification, ReportData64, TdReportKind, TdxQuoteMetadata, TdxVerifier, TeeError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The only TEE vendor supported by this verifier.
///
/// Any other vendor (e.g. `AMD-SEV-SNP`, `Intel-SGX`, `NVIDIA-H100-CC`) is
/// explicitly rejected with [`TeeVerificationError::UnsupportedVendor`].
pub const INTEL_TDX_VENDOR: &str = "Intel-TDX";

/// TEE Attestation Quote submitted by a confidential compute node.
///
/// Only Intel TDX v4 (TD10) and v5 (TD15) quotes verified through `arkhe-tee`
/// (`dcap-qvl`) are accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeQuote {
    /// Hardware TEE vendor identifier. Must equal [`INTEL_TDX_VENDOR`].
    pub vendor: String,
    /// Caller-supplied enclave measurement digest (informational; authoritative
    /// `MRTD` and `RTMR0..3` are always extracted from the verified TDX quote).
    pub enclave_measurement: Digest32,
    /// Claimed inference root bound into the quote's 64-byte `report_data` via
    /// `arkhe_tee::derive_report_data(inference_root.as_bytes())`.
    pub report_data: Digest32,
    /// Raw Intel TDX DCAP quote bytes.
    pub raw_quote: Vec<u8>,
}

/// A single allowlisted Intel TDX enclave measurement profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedTdxMeasurement {
    /// Expected 48-byte `MRTD` (initial TD measurement).
    pub mr_td: Digest48,
    /// Optional expected values for `RTMR0..RTMR3`. Any `Some(expected)` slot
    /// must match the verified quote byte-for-byte.
    pub rtmrs: [Option<Digest48>; 4],
}

impl AllowedTdxMeasurement {
    /// Allow a TD image with a specific `MRTD` and exact `RTMR0..3` values.
    pub fn exact(mr_td: Digest48, rtmrs: [Digest48; 4]) -> Self {
        Self {
            mr_td,
            rtmrs: rtmrs.map(Some),
        }
    }

    /// Allow a TD image matching `MRTD` with caller-chosen RTMR constraints.
    pub fn with_rtmrs(mr_td: Digest48, rtmrs: [Option<Digest48>; 4]) -> Self {
        Self { mr_td, rtmrs }
    }

    fn matches(&self, metadata: &TdxQuoteMetadata) -> bool {
        if metadata.mr_td != self.mr_td {
            return false;
        }
        for (idx, expected_rtmr) in self.rtmrs.iter().enumerate() {
            if let Some(expected) = expected_rtmr {
                if metadata.rtmrs[idx] != *expected {
                    return false;
                }
            }
        }
        true
    }
}

/// Allowlist of permitted Intel TDX enclave measurements (`MRTD` and `RTMR0..3`).
///
/// Fails closed when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxMeasurementAllowlist {
    pub entries: Vec<AllowedTdxMeasurement>,
}

impl TdxMeasurementAllowlist {
    pub fn new(entries: Vec<AllowedTdxMeasurement>) -> Self {
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn check(&self, metadata: &TdxQuoteMetadata) -> Result<(), TeeVerificationError> {
        if self.entries.is_empty() {
            return Err(TeeVerificationError::EmptyMeasurementAllowlist);
        }
        if self.entries.iter().any(|entry| entry.matches(metadata)) {
            return Ok(());
        }
        Err(TeeVerificationError::MeasurementNotAllowed {
            mr_td: metadata.mr_td.to_hex(),
            reason: "quote MRTD and RTMR0..3 did not match any allowlisted TDX profile".to_string(),
        })
    }
}

/// Policy governing acceptable Intel DCAP TCB statuses and advisories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbPolicy {
    /// Permitted `dcap-qvl` TCB status strings (e.g. `["UpToDate"]`).
    pub allowed_statuses: Vec<String>,
    /// When true, any non-empty `advisory_ids` list causes verification to fail.
    pub reject_advisories: bool,
}

impl TcbPolicy {
    /// Strict production policy: only `UpToDate` with zero advisories.
    pub fn strict() -> Self {
        Self {
            allowed_statuses: vec!["UpToDate".to_string()],
            reject_advisories: true,
        }
    }
}

impl Default for TcbPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

/// Policy governing collateral provenance and staleness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollateralPolicy {
    /// When true, reject any verification whose collateral did not come from a
    /// live PCCS fetch (`degraded == true` or `CollateralValidity != Fresh`).
    pub require_fresh_pccs: bool,
    /// When false, reject `CollateralValidity::StaleCache` even in offline mode.
    pub allow_stale_cache: bool,
    /// Optional hard upper bound on collateral age in seconds.
    pub max_collateral_age_secs: Option<u64>,
}

impl CollateralPolicy {
    /// Fail-closed policy: require live PCCS collateral (`Fresh`, non-degraded)
    /// and never accept stale cache entries.
    pub fn strict() -> Self {
        Self {
            require_fresh_pccs: true,
            allow_stale_cache: false,
            max_collateral_age_secs: Some(24 * 3600),
        }
    }

    /// Air-gapped / offline cache policy: permits `LocalCache` within TTL, but
    /// still fails closed on `StaleCache` or age exceeding `max_collateral_age_secs`.
    pub fn offline_cached(max_collateral_age_secs: u64) -> Self {
        Self {
            require_fresh_pccs: false,
            allow_stale_cache: false,
            max_collateral_age_secs: Some(max_collateral_age_secs),
        }
    }
}

impl Default for CollateralPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

/// Configuration for [`TeeQuoteVerifier`].
#[derive(Clone, Debug)]
pub struct TeeVerifierConfig {
    pub tdx_verifier: TdxVerifier,
    pub measurement_allowlist: TdxMeasurementAllowlist,
    pub tcb_policy: TcbPolicy,
    pub collateral_policy: CollateralPolicy,
}

impl TeeVerifierConfig {
    /// Strict fail-closed configuration using `TdxVerifier::production()`, an
    /// empty measurement allowlist (callers must explicitly allowlist TDs),
    /// strict TCB policy, and strict collateral freshness policy.
    pub fn strict_default() -> Self {
        Self {
            tdx_verifier: TdxVerifier::production(),
            measurement_allowlist: TdxMeasurementAllowlist::default(),
            tcb_policy: TcbPolicy::strict(),
            collateral_policy: CollateralPolicy::strict(),
        }
    }

    /// Offline configuration with network disabled (`network_timeout = 0`),
    /// suitable for air-gapped environments with pre-populated collateral cache.
    pub fn offline(
        cache_dir: Option<std::path::PathBuf>,
        measurement_allowlist: TdxMeasurementAllowlist,
        collateral_ttl: Duration,
    ) -> Self {
        let mut tdx_verifier = TdxVerifier::production()
            .with_network_timeout(Duration::ZERO)
            .with_collateral_ttl(collateral_ttl);
        if let Some(dir) = cache_dir {
            tdx_verifier = tdx_verifier.with_cache_dir(dir);
        }
        Self {
            tdx_verifier,
            measurement_allowlist,
            tcb_policy: TcbPolicy::strict(),
            collateral_policy: CollateralPolicy::offline_cached(collateral_ttl.as_secs()),
        }
    }
}

impl Default for TeeVerifierConfig {
    fn default() -> Self {
        Self::strict_default()
    }
}

/// Audited metadata produced by a verified Intel TDX quote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTeeAttestation {
    pub vendor: String,
    pub quote_version: u16,
    pub report_kind: TdReportKind,
    pub mr_td: Digest48,
    pub rtmrs: [Digest48; 4],
    pub report_data: ReportData64,
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    pub collateral_source: CollateralSource,
    pub collateral_validity: CollateralValidity,
    pub degraded: bool,
    pub verified_at_unix_us: u64,
    /// BLAKE3 digest of the verified raw quote bytes (for on-chain anchoring).
    pub quote_digest: Digest32,
}

/// Typed fail-closed errors returned by [`TeeQuoteVerifier`].
#[derive(Debug, Error)]
pub enum TeeVerificationError {
    #[error("fornecedor TEE não suportado '{vendor}'; apenas '{INTEL_TDX_VENDOR}' é suportado")]
    UnsupportedVendor { vendor: String },

    #[error("os bytes da cotação TEE estão vazios")]
    EmptyQuote,

    #[error("report_data declarado na cotação ({claimed:?}) não corresponde ao inference_root esperado ({expected:?})")]
    ClaimedReportDataMismatch {
        expected: Digest32,
        claimed: Digest32,
    },

    #[error("a lista de permissões de medição TDX está vazia; falhando de forma fechada")]
    EmptyMeasurementAllowlist,

    #[error("medição TDX rejeitada (MRTD={mr_td}): {reason}")]
    MeasurementNotAllowed { mr_td: String, reason: String },

    #[error("status TCB TDX '{status}' rejeitado pela política (avisos: {advisory_ids:?})")]
    TcbStatusRejected {
        status: String,
        advisory_ids: Vec<String>,
    },

    #[error("colateral degradado rejeitado pela política estrita de atualização (source={collateral_source}, validity={validity})")]
    DegradedCollateralRejected {
        collateral_source: String,
        validity: String,
    },

    #[error("colateral obsoleto rejeitado pela política (age={age_secs}s, max_age={max_age_secs:?}s)")]
    StaleCollateralRejected {
        age_secs: u64,
        max_age_secs: Option<u64>,
    },

    #[error("erro de verificação Intel TDX: {0}")]
    Tdx(#[from] TeeError),
}

/// Evaluate measurement allowlist, TCB policy, and collateral freshness policy
/// against a parsed TDX quote and `dcap-qvl` verification output.
pub fn evaluate_verification_policies(
    metadata: &TdxQuoteMetadata,
    verification: &QuoteVerification,
    config: &TeeVerifierConfig,
) -> Result<(), TeeVerificationError> {
    if !verification.valid {
        return Err(TeeVerificationError::Tdx(TeeError::verification_failed(
            "dcap-qvl marked quote as invalid",
        )));
    }

    // 1. Enforce measurement allowlist (MRTD + RTMR0..3).
    config.measurement_allowlist.check(metadata)?;

    // 2. Enforce collateral freshness and staleness policy.
    let cp = &config.collateral_policy;
    if cp.require_fresh_pccs
        && (verification.degraded || verification.collateral_validity != CollateralValidity::Fresh)
    {
        return Err(TeeVerificationError::DegradedCollateralRejected {
            collateral_source: verification.collateral_source.describe(),
            validity: format!("{:?}", verification.collateral_validity),
        });
    }

    if !cp.allow_stale_cache && verification.collateral_validity == CollateralValidity::StaleCache {
        return Err(TeeVerificationError::StaleCollateralRejected {
            age_secs: verification.collateral_age.as_secs(),
            max_age_secs: cp.max_collateral_age_secs,
        });
    }

    if let Some(max_age) = cp.max_collateral_age_secs {
        let age_secs = verification.collateral_age.as_secs();
        if age_secs > max_age {
            return Err(TeeVerificationError::StaleCollateralRejected {
                age_secs,
                max_age_secs: Some(max_age),
            });
        }
    }

    // 3. Enforce TCB status and advisory policy.
    let tp = &config.tcb_policy;
    let status_allowed = tp
        .allowed_statuses
        .iter()
        .any(|allowed| allowed == &verification.tcb_status);
    let advisories_rejected = tp.reject_advisories && !verification.advisory_ids.is_empty();
    if !status_allowed || advisories_rejected {
        return Err(TeeVerificationError::TcbStatusRejected {
            status: verification.tcb_status.clone(),
            advisory_ids: verification.advisory_ids.clone(),
        });
    }

    Ok(())
}

/// Fail-closed TEE quote verifier backed by `arkhe-tee` (`dcap-qvl`).
#[derive(Clone, Debug)]
pub struct TeeQuoteVerifier {
    config: TeeVerifierConfig,
}

impl TeeQuoteVerifier {
    pub fn new(config: TeeVerifierConfig) -> Self {
        Self { config }
    }

    pub fn strict_default() -> Self {
        Self::new(TeeVerifierConfig::strict_default())
    }

    pub fn config(&self) -> &TeeVerifierConfig {
        &self.config
    }

    fn precheck(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<TdxQuoteMetadata, TeeVerificationError> {
        if quote.vendor != INTEL_TDX_VENDOR {
            return Err(TeeVerificationError::UnsupportedVendor {
                vendor: quote.vendor.clone(),
            });
        }

        if quote.raw_quote.is_empty() {
            return Err(TeeVerificationError::EmptyQuote);
        }

        if quote.report_data != *expected_inference_root {
            return Err(TeeVerificationError::ClaimedReportDataMismatch {
                expected: *expected_inference_root,
                claimed: quote.report_data,
            });
        }

        // Fail closed before parsing/network if no measurements are allowlisted.
        if self.config.measurement_allowlist.is_empty() {
            return Err(TeeVerificationError::EmptyMeasurementAllowlist);
        }

        // Parse TDX v4/v5 quote via `arkhe-tee` (`dcap-qvl`). Rejects SGX and
        // malformed inputs with typed `TeeError`s.
        let metadata = parse_tdx_quote(&quote.raw_quote)?;

        // Enforce domain-tagged `report_data` derivation (`BLAKE3("ARKHE-TEE" || inference_root)`).
        if !metadata.report_data_matches(expected_inference_root.as_bytes()) {
            let expected =
                ReportData64::from(derive_report_data(expected_inference_root.as_bytes()));
            return Err(TeeVerificationError::Tdx(TeeError::ReportDataMismatch {
                expected: expected.to_hex(),
                observed: metadata.report_data.to_hex(),
            }));
        }

        // Reject disallowed MRTD / RTMR0..3 before doing collateral I/O.
        self.config.measurement_allowlist.check(&metadata)?;

        Ok(metadata)
    }

    fn build_verified_attestation(
        quote: &TeeQuote,
        metadata: TdxQuoteMetadata,
        verification: QuoteVerification,
    ) -> VerifiedTeeAttestation {
        VerifiedTeeAttestation {
            vendor: quote.vendor.clone(),
            quote_version: verification.quote_version,
            report_kind: verification.report_kind,
            mr_td: metadata.mr_td,
            rtmrs: metadata.rtmrs,
            report_data: verification.report_data,
            tcb_status: verification.tcb_status,
            advisory_ids: verification.advisory_ids,
            collateral_source: verification.collateral_source,
            collateral_validity: verification.collateral_validity,
            degraded: verification.degraded,
            verified_at_unix_us: verification.verified_at_unix_us,
            quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
        }
    }

    /// Synchronously verify an Intel TDX quote against `expected_inference_root`.
    ///
    /// Note: if called from within an active Tokio runtime, `arkhe-tee` returns
    /// [`TeeError::NestedRuntime`]; async callers should use [`Self::verify_quote_async`].
    pub fn verify_quote(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        let metadata = self.precheck(quote, expected_inference_root)?;
        let verification = self
            .config
            .tdx_verifier
            .verify_with_claim(&quote.raw_quote, expected_inference_root.as_bytes())?;
        evaluate_verification_policies(&metadata, &verification, &self.config)?;
        Ok(Self::build_verified_attestation(
            quote,
            metadata,
            verification,
        ))
    }

    /// Asynchronously verify an Intel TDX quote against `expected_inference_root`.
    pub async fn verify_quote_async(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        let metadata = self.precheck(quote, expected_inference_root)?;
        let verification = self
            .config
            .tdx_verifier
            .verify_async_with_claim(&quote.raw_quote, expected_inference_root.as_bytes())
            .await?;
        evaluate_verification_policies(&metadata, &verification, &self.config)?;
        Ok(Self::build_verified_attestation(
            quote,
            metadata,
            verification,
        ))
    }
}

/// Pluggable TEE quote verification backend.
///
/// Production code uses [`TeeQuoteVerifier`] backed by `arkhe-tee` (`dcap-qvl`).
#[async_trait::async_trait]
pub trait TeeVerifierBackend: Send + Sync {
    fn verify_quote(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError>;

    async fn verify_quote_async(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        self.verify_quote(quote, expected_inference_root)
    }
}

#[async_trait::async_trait]
impl TeeVerifierBackend for TeeQuoteVerifier {
    fn verify_quote(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        TeeQuoteVerifier::verify_quote(self, quote, expected_inference_root)
    }

    async fn verify_quote_async(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        TeeQuoteVerifier::verify_quote_async(self, quote, expected_inference_root).await
    }
}

impl TeeQuoteVerifier {
    /// Synchronously verify an Intel TDX quote offline using serialized `arkhe_tee::CachedCollateral` JSON.
    pub fn verify_quote_with_collateral(
        &self,
        quote: &TeeQuote,
        expected_inference_root: &Digest32,
        collateral_json: &str,
    ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
        let cached: arkhe_tee::CachedCollateral = serde_json::from_str(collateral_json)
            .map_err(|e| {
                TeeVerificationError::Tdx(TeeError::verification_failed(format!(
                    "colateral DCAP JSON inválido: {e}"
                )))
            })?;

        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir().join(format!(
            "arkhe-spice-dcap-offline-{}-{}",
            std::process::id(),
            unique_id
        ));
        std::fs::create_dir_all(&temp_dir).map_err(|e| {
            TeeVerificationError::Tdx(TeeError::verification_failed(format!(
                "falha ao criar cache temporário de colateral DCAP: {e}"
            )))
        })?;
        cached.save(&temp_dir).map_err(|e| {
            let _ = std::fs::remove_dir_all(&temp_dir);
            TeeVerificationError::Tdx(TeeError::verification_failed(format!(
                "falha ao persistir colateral DCAP: {e}"
            )))
        })?;

        let mut cfg = self.config.clone();
        cfg.tdx_verifier = cfg
            .tdx_verifier
            .with_network_timeout(Duration::ZERO)
            .with_cache_dir(temp_dir.clone());
        let offline_verifier = TeeQuoteVerifier::new(cfg);
        let result = offline_verifier.verify_quote(quote, expected_inference_root);
        let _ = std::fs::remove_dir_all(&temp_dir);
        result
    }
}

impl Default for TeeQuoteVerifier {
    fn default() -> Self {
        Self::strict_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcap_qvl::quote::{
        AuthData, AuthDataV4, CertificationData, Data, EnclaveReport, Header,
        QEReportCertificationData, Quote, Report, TDReport10, TDReport15,
    };
    use scale::Encode;

    fn make_header(version: u16, tee_type: u32) -> Header {
        Header {
            version,
            attestation_key_type: 2,
            tee_type,
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: [0u8; 16],
            user_data: [0u8; 20],
        }
    }

    fn make_auth_data_v4() -> AuthData {
        AuthData::V4(AuthDataV4 {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: [0u8; 64],
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::new(Vec::new()),
            },
            qe_report_data: QEReportCertificationData {
                qe_report: [0u8; 384],
                qe_report_signature: [0u8; 64],
                qe_auth_data: Data::new(Vec::new()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::new(Vec::new()),
                },
            },
        })
    }

    fn make_td10_report(
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        report_data: [u8; 64],
    ) -> TDReport10 {
        TDReport10 {
            tee_tcb_svn: [0u8; 16],
            mr_seam: [0u8; 48],
            mr_signer_seam: [0u8; 48],
            seam_attributes: [0u8; 8],
            td_attributes: [0u8; 8],
            xfam: [0u8; 8],
            mr_td,
            mr_config_id: [0x10u8; 48],
            mr_owner: [0x11u8; 48],
            mr_owner_config: [0x12u8; 48],
            rt_mr0: rtmrs[0],
            rt_mr1: rtmrs[1],
            rt_mr2: rtmrs[2],
            rt_mr3: rtmrs[3],
            report_data,
        }
    }

    fn synthetic_tdx_v4_quote(
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        report_data: [u8; 64],
    ) -> Vec<u8> {
        Quote {
            header: make_header(4, arkhe_tee::TEE_TYPE_TDX),
            report: Report::TD10(make_td10_report(mr_td, rtmrs, report_data)),
            auth_data: make_auth_data_v4(),
        }
        .encode()
    }

    fn synthetic_tdx_v5_quote(
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        report_data: [u8; 64],
    ) -> Vec<u8> {
        Quote {
            header: make_header(5, arkhe_tee::TEE_TYPE_TDX),
            report: Report::TD15(TDReport15 {
                base: make_td10_report(mr_td, rtmrs, report_data),
                tee_tcb_svn2: [0u8; 16],
                mr_service_td: [0x5au8; 48],
            }),
            auth_data: make_auth_data_v4(),
        }
        .encode()
    }

    fn synthetic_sgx_quote() -> Vec<u8> {
        Quote {
            header: make_header(4, arkhe_tee::TEE_TYPE_SGX),
            report: Report::SgxEnclave(EnclaveReport {
                cpu_svn: [0u8; 16],
                misc_select: 0,
                reserved1: [0u8; 28],
                attributes: [0u8; 16],
                mr_enclave: [0u8; 32],
                reserved2: [0u8; 32],
                mr_signer: [0u8; 32],
                reserved3: [0u8; 96],
                isv_prod_id: 0,
                isv_svn: 0,
                reserved4: [0u8; 60],
                report_data: [0u8; 64],
            }),
            auth_data: make_auth_data_v4(),
        }
        .encode()
    }

    fn offline_verifier_with_allowlist(mr_td: [u8; 48], rtmrs: [[u8; 48]; 4]) -> TeeQuoteVerifier {
        let allowlist = TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
            Digest48::from(mr_td),
            rtmrs.map(Digest48::from),
        )]);
        TeeQuoteVerifier::new(TeeVerifierConfig::offline(
            None,
            allowlist,
            Duration::from_secs(3600),
        ))
    }

    #[test]
    fn rejects_unsupported_vendors_explicitly() {
        let root = arkhe_core::hash_blake3(b"inference_root_value");
        let verifier = TeeQuoteVerifier::strict_default();

        for vendor in ["AMD-SEV-SNP", "Intel-SGX", "NVIDIA-H100-CC", ""] {
            let quote = TeeQuote {
                vendor: vendor.to_string(),
                enclave_measurement: arkhe_core::hash_blake3(b"vllm_container"),
                report_data: root,
                raw_quote: b"synthetic-forged-bytes".to_vec(),
            };
            match verifier.verify_quote(&quote, &root) {
                Err(TeeVerificationError::UnsupportedVendor { vendor: seen }) => {
                    assert_eq!(seen, vendor);
                }
                other => panic!("expected UnsupportedVendor for '{vendor}', got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_legacy_prefix_stub_for_intel_tdx() {
        let root = arkhe_core::hash_blake3(b"inference_root_value");
        let mr_td = [0xaa; 48];
        let rtmrs = [[0x01; 48], [0x02; 48], [0x03; 48], [0x04; 48]];
        let verifier = offline_verifier_with_allowlist(mr_td, rtmrs);

        let quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: b"forged-stub-payload".to_vec(),
        };

        assert!(matches!(
            verifier.verify_quote(&quote, &root),
            Err(TeeVerificationError::Tdx(TeeError::QuoteParse { .. }))
        ));
    }

    #[test]
    fn rejects_sgx_quote_with_not_a_tdx_quote() {
        let root = arkhe_core::hash_blake3(b"inference_root_sgx");
        let mr_td = [0xaa; 48];
        let rtmrs = [[0x01; 48], [0x02; 48], [0x03; 48], [0x04; 48]];
        let verifier = offline_verifier_with_allowlist(mr_td, rtmrs);

        let quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_sgx_quote(),
        };

        assert!(matches!(
            verifier.verify_quote(&quote, &root),
            Err(TeeVerificationError::Tdx(TeeError::NotATdxQuote { .. }))
        ));
    }

    #[test]
    fn rejects_synthetic_unsigned_tdx_v4_and_v5_quotes() {
        let root = arkhe_core::hash_blake3(b"inference_root_tdx");
        let mr_td = [0xab; 48];
        let rtmrs = [[0x11; 48], [0x22; 48], [0x33; 48], [0x44; 48]];
        let report_data = derive_report_data(root.as_bytes());
        let verifier = offline_verifier_with_allowlist(mr_td, rtmrs);

        for raw in [
            synthetic_tdx_v4_quote(mr_td, rtmrs, report_data),
            synthetic_tdx_v5_quote(mr_td, rtmrs, report_data),
        ] {
            let quote = TeeQuote {
                vendor: INTEL_TDX_VENDOR.to_string(),
                enclave_measurement: Digest32::ZERO,
                report_data: root,
                raw_quote: raw,
            };
            // Offline with no cache fails closed (NoCollateralAvailable) and
            // never accepts an unsigned synthetic quote.
            assert!(
                verifier.verify_quote(&quote, &root).is_err(),
                "unsigned synthetic TDX quote must be rejected"
            );
        }

        // Also test with a synthetic cached collateral file so execution reaches
        // `dcap_qvl::verify::verify` and fails cryptographically.
        let cache_dir =
            std::env::temp_dir().join(format!("arkhe-spice-test-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache_dir);
        std::fs::create_dir_all(&cache_dir).expect("create temp cache dir");

        let dummy_collateral = dcap_qvl::QuoteCollateralV3 {
            pck_crl_issuer_chain: "issuer".into(),
            root_ca_crl: vec![1],
            pck_crl: vec![2],
            tcb_info_issuer_chain: "tcb-issuer".into(),
            tcb_info: "{}".into(),
            tcb_info_signature: vec![3],
            qe_identity_issuer_chain: "qe-issuer".into(),
            qe_identity: "{}".into(),
            qe_identity_signature: vec![4],
            pck_certificate_chain: None,
        };
        let cached = arkhe_tee::CachedCollateral::new(
            dummy_collateral,
            arkhe_tee::now_unix_us(),
            CollateralSource::Pccs {
                url: "https://pccs.example".into(),
            },
        );
        cached.save(&cache_dir).expect("save synthetic collateral");

        let allowlist = TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
            Digest48::from(mr_td),
            rtmrs.map(Digest48::from),
        )]);
        let cached_verifier = TeeQuoteVerifier::new(TeeVerifierConfig::offline(
            Some(cache_dir.clone()),
            allowlist,
            Duration::from_secs(3600),
        ));

        let v4_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_tdx_v4_quote(mr_td, rtmrs, report_data),
        };
        assert!(matches!(
            cached_verifier.verify_quote(&v4_quote, &root),
            Err(TeeVerificationError::Tdx(
                TeeError::VerificationFailed { .. }
            ))
        ));

        let v5_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_tdx_v5_quote(mr_td, rtmrs, report_data),
        };
        assert!(matches!(
            cached_verifier.verify_quote(&v5_quote, &root),
            Err(TeeVerificationError::Tdx(
                TeeError::VerificationFailed { .. }
            ))
        ));

        let _ = std::fs::remove_dir_all(&cache_dir);
    }

    #[test]
    fn rejects_report_data_mismatch_and_disallowed_measurements() {
        let root = arkhe_core::hash_blake3(b"inference_root_expected");
        let other_root = arkhe_core::hash_blake3(b"inference_root_wrong");
        let mr_td = [0xaa; 48];
        let rtmrs = [[0x01; 48], [0x02; 48], [0x03; 48], [0x04; 48]];
        let verifier = offline_verifier_with_allowlist(mr_td, rtmrs);

        // Wrong report_data inside quote bytes
        let quote_bad_rd = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_tdx_v4_quote(
                mr_td,
                rtmrs,
                derive_report_data(other_root.as_bytes()),
            ),
        };
        assert!(matches!(
            verifier.verify_quote(&quote_bad_rd, &root),
            Err(TeeVerificationError::Tdx(
                TeeError::ReportDataMismatch { .. }
            ))
        ));

        // Disallowed MRTD
        let quote_bad_mrtd = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_tdx_v4_quote(
                [0xff; 48],
                rtmrs,
                derive_report_data(root.as_bytes()),
            ),
        };
        assert!(matches!(
            verifier.verify_quote(&quote_bad_mrtd, &root),
            Err(TeeVerificationError::MeasurementNotAllowed { .. })
        ));

        // Disallowed RTMR2
        let mut bad_rtmrs = rtmrs;
        bad_rtmrs[2] = [0xee; 48];
        let quote_bad_rtmr = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: root,
            raw_quote: synthetic_tdx_v4_quote(
                mr_td,
                bad_rtmrs,
                derive_report_data(root.as_bytes()),
            ),
        };
        assert!(matches!(
            verifier.verify_quote(&quote_bad_rtmr, &root),
            Err(TeeVerificationError::MeasurementNotAllowed { .. })
        ));
    }

    #[test]
    fn enforces_strict_tcb_and_collateral_freshness_policies() {
        let root = arkhe_core::hash_blake3(b"inference_root_policy");
        let mr_td = [0x12; 48];
        let rtmrs = [[0x01; 48], [0x02; 48], [0x03; 48], [0x04; 48]];
        let report_data = derive_report_data(root.as_bytes());
        let raw = synthetic_tdx_v4_quote(mr_td, rtmrs, report_data);
        let metadata = parse_tdx_quote(&raw).expect("synthetic v4 parses");

        let mut config = TeeVerifierConfig::strict_default();
        config.measurement_allowlist =
            TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                Digest48::from(mr_td),
                rtmrs.map(Digest48::from),
            )]);

        let fresh_ok = QuoteVerification {
            valid: true,
            report_data: ReportData64::from(report_data),
            tcb_status: "UpToDate".to_string(),
            advisory_ids: vec![],
            qe_status: "UpToDate".to_string(),
            platform_status: "UpToDate".to_string(),
            quote_version: 4,
            report_kind: TdReportKind::Td10,
            collateral_source: CollateralSource::Pccs {
                url: "https://pccs.phala.network".to_string(),
            },
            collateral_age: Duration::from_secs(10),
            collateral_validity: CollateralValidity::Fresh,
            degraded: false,
            verified_at_unix_us: 1_700_000_000_000_000,
        };
        assert!(evaluate_verification_policies(&metadata, &fresh_ok, &config).is_ok());

        // Degraded local cache must fail closed under strict policy
        let mut degraded = fresh_ok.clone();
        degraded.degraded = true;
        degraded.collateral_validity = CollateralValidity::LocalCache;
        assert!(matches!(
            evaluate_verification_policies(&metadata, &degraded, &config),
            Err(TeeVerificationError::DegradedCollateralRejected { .. })
        ));

        // Stale cache must fail closed even in offline_cached policy
        let mut offline_cfg = config.clone();
        offline_cfg.collateral_policy = CollateralPolicy::offline_cached(3600);
        assert!(evaluate_verification_policies(&metadata, &degraded, &offline_cfg).is_ok());

        let mut stale = degraded.clone();
        stale.collateral_validity = CollateralValidity::StaleCache;
        stale.collateral_age = Duration::from_secs(7200);
        assert!(matches!(
            evaluate_verification_policies(&metadata, &stale, &offline_cfg),
            Err(TeeVerificationError::StaleCollateralRejected { .. })
        ));

        // OutOfDate TCB status must fail closed under strict TCB policy
        let mut out_of_date = fresh_ok.clone();
        out_of_date.tcb_status = "OutOfDate".to_string();
        assert!(matches!(
            evaluate_verification_policies(&metadata, &out_of_date, &config),
            Err(TeeVerificationError::TcbStatusRejected { .. })
        ));

        // Non-empty advisories must fail closed when reject_advisories = true
        let mut with_advisory = fresh_ok;
        with_advisory.advisory_ids = vec!["INTEL-SA-00001".to_string()];
        assert!(matches!(
            evaluate_verification_policies(&metadata, &with_advisory, &config),
            Err(TeeVerificationError::TcbStatusRejected { .. })
        ));
    }
}
