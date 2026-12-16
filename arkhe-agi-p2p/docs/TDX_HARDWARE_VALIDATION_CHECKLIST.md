# Intel TDX Hardware Validation Checklist (`arkhe-tee` / `arkhe-spice`)

> **Production Gate**: Do **not** enable `ProvenanceRoute::TeeAccelerated` in production until every item below has been executed and signed off on real Intel TDX hardware. As documented in `safe-core-monorepo/crates/arkhe-tee/README.md`, unit tests in `arkhe-tee` and `arkhe-spice` exercise pure logic, synthetic quote parsing, offline cache behavior, and fail-closed rejection only — no live TDX quote or live PCCS collateral has been validated in CI.

## 1. Real Quote Generation & Parsing
- [ ] Generate a live Intel TDX v4 (`TDReport10`) quote on a target Intel TDX host (e.g., 4th/5th Gen Xeon Scalable) with `report_data = arkhe_tee::derive_report_data(inference_root.as_bytes())`.
- [ ] Generate a live Intel TDX v5 (`TDReport15`) quote if TDX 1.5 hosts are in the fleet.
- [ ] Confirm `arkhe_tee::parse_tdx_quote` decodes `quote_version`, `MRTD`, `RTMR0..3`, and `report_data` without error and matches Intel DCAP `quote-tool` output byte-for-byte.

## 2. Live PCCS Collateral & Cryptographic Verification
- [ ] Build `arkhe-spice` with `--features pccs` and run `TeeQuoteVerifier::verify_quote` against a real Intel TDX quote and live PCCS endpoint (`https://pccs.phala.network` or self-hosted Intel PCCS).
- [ ] Confirm `dcap_qvl::verify::verify` validates the full PCK certificate chain, QE identity, TCB info, and CRLs against Intel's root CA.
- [ ] Verify that mutating 1 bit in the quote signature, `MRTD`, `RTMR0..3`, or `report_data` causes `TeeQuoteVerifier::verify_quote` to fail closed.

## 3. Collateral Freshness & Air-Gapped Cache Behavior
- [ ] Confirm live PCCS fetches produce `degraded == false` and `CollateralValidity::Fresh` and pass `CollateralPolicy::strict()`.
- [ ] Disconnect PCCS and confirm `CollateralPolicy::strict()` rejects cached fallback (`DegradedCollateralRejected`).
- [ ] Confirm `CollateralPolicy::offline_cached(ttl)` accepts a fresh `LocalCache` entry within TTL and rejects expired `StaleCache` entries (`StaleCollateralRejected`).

## 4. RTMR Extension & Kernel ABI Verification
- [ ] Confirm target Linux kernel headers match `arkhe-tee`'s `TDX_EXTEND_RTMR_IOCTL` struct layout (`data[64]` + `u64` index, 72 bytes) or TSM sysfs `/sys/kernel/tsm/mr/rtmrN` extend semantics.
- [ ] Extend `RTMR2`/`RTMR3` on a live TD, read back the register, and confirm `observed == SHA-384(previous || new)` (`TEE-02`).

## 5. Measurement Allowlist & TCB Policy Sign-Off
- [ ] Record canonical `MRTD` and `RTMR0..3` digests for every production inference container image in `TdxMeasurementAllowlist`.
- [ ] Confirm `TcbPolicy::strict()` (`allowed_statuses = ["UpToDate"]`, `reject_advisories = true`) matches the production fleet's actual TCB status and document any governance-approved advisory exceptions.
- [ ] Confirm `InferenceAttestation.sol` has authorized attester addresses granted by governance admin and test end-to-end anchoring with `ProvenanceRoute.TeeAccelerated`.
