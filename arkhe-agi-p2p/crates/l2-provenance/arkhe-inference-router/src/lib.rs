use arkhe_afir::verifier::{
    AfirReplayGuard, AfirReplayPolicy, AfirVerifier, VerificationError as AfirVerificationError,
};
use arkhe_afir::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_spice::{
    InferenceChain, TeeQuote, TeeQuoteVerifier, TeeVerificationError, TeeVerifierBackend,
    VerifiedTeeAttestation, ZkmlError, ZkmlProof, ZkmlVerifier,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceRoute {
    /// Default path: Post-quantum ML-DSA-65, TEE-free, ~0.785ms overhead
    AfirDefault,
    /// Accelerated path with hardware Intel TDX attestation
    TeeAccelerated,
    /// High-assurance selective path with ZKML
    ZkmlCertified,
    /// Mandatory composite path for critical inferences: requires BOTH Intel TDX AND real ZKML SNARK
    DualTeeZkml,
}

/// Typed attestation proof submitted to [`SemanticInferenceRouter::route_inference`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationProof {
    Afir(AfirReceipt),
    Tee(TeeQuote),
    Zkml(ZkmlProof),
    DualTeeZkml {
        tee_quote: TeeQuote,
        zkml_proof: ZkmlProof,
    },
}

/// Verified proof artifact attached to [`RoutedInferenceEnvelope`] for downstream audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifiedProofArtifact {
    Afir(AfirReceipt),
    Tee(Box<VerifiedTeeAttestation>),
    Zkml(ZkmlProof),
    DualTeeZkml {
        tee: Box<VerifiedTeeAttestation>,
        zkml: ZkmlProof,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutedInferenceEnvelope {
    pub route: ProvenanceRoute,
    pub session_id: String,
    pub inference_root: Digest32,
    pub proof: VerifiedProofArtifact,
}

/// Fail-closed errors returned when proof verification or binding checks fail.
#[derive(Debug, Error)]
pub enum RoutingError {
    #[error("Falha na verificação do recibo AFiR: {0}")]
    AfirVerification(#[from] AfirVerificationError),

    #[error("Divergência de vínculo no recibo AFiR em `{field}`: esperado {expected}, recebido {actual}")]
    AfirBindingMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },

    #[error("Falha na verificação da cotação TEE: {0}")]
    TeeVerification(#[from] TeeVerificationError),

    #[error("Falha na verificação da prova ZKML: {0}")]
    ZkmlVerification(#[from] ZkmlError),

    #[error("Inferências críticas exigem a rota composta DualTeeZkml (TEE + ZKML); prova de camada única rejeitada")]
    CriticalRouteRequiresDualProof,
}

pub struct SemanticInferenceRouter {
    chain: InferenceChain,
    tee_verifier: Box<dyn TeeVerifierBackend>,
    zkml_verifier: Arc<ZkmlVerifier>,
    trusted_afir_keys: Vec<MlDsa65PublicKey>,
    replay_guard: Option<AfirReplayGuard>,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

fn system_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl SemanticInferenceRouter {
    pub fn new() -> Self {
        Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(TeeQuoteVerifier::strict_default()),
            zkml_verifier: Arc::new(ZkmlVerifier::new()),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        }
    }

    /// Cria um roteador configurado com verificação Intel TDX estrita e o backend
    /// somente-verificador Halo2-KZG BN256 vinculado ao SRS de cerimônia e ao registro de modelos.
    #[cfg(feature = "zkml-halo2")]
    pub fn with_halo2_kzg(
        tee_verifier: impl TeeVerifierBackend + 'static,
        srs: arkhe_spice::Halo2CeremonySrs,
        registry: arkhe_spice::Halo2ModelRegistry,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(tee_verifier),
            zkml_verifier: Arc::new(ZkmlVerifier::halo2_kzg(srs, registry)?),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        })
    }

    /// Cria um roteador configurado com verificação estrita Intel TDX e o backend real RISC0-STARK
    /// fixado em `allowed_image_ids` (uma lista vazia falha de forma fechada).
    #[cfg(feature = "zkml-risc0")]
    pub fn with_risc0_stark(
        tee_verifier: impl TeeVerifierBackend + 'static,
        allowed_image_ids: Vec<Digest32>,
    ) -> Self {
        Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(tee_verifier),
            zkml_verifier: Arc::new(ZkmlVerifier::risc0_stark(allowed_image_ids)),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        }
    }

    /// Cria um roteador configurado com verificação Intel TDX e o backend composto
    /// Halo2-KZG (SRS de cerimônia + registro de modelos) + RISC0-STARK.
    #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
    pub fn with_composite_zkml(
        tee_verifier: impl TeeVerifierBackend + 'static,
        srs: arkhe_spice::Halo2CeremonySrs,
        registry: arkhe_spice::Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(tee_verifier),
            zkml_verifier: Arc::new(ZkmlVerifier::composite(srs, registry, allowed_image_ids)?),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        })
    }

    pub fn with_verifiers(tee_verifier: TeeQuoteVerifier, zkml_verifier: ZkmlVerifier) -> Self {
        Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(tee_verifier),
            zkml_verifier: Arc::new(zkml_verifier),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        }
    }

    pub fn with_backends(
        tee_verifier: impl TeeVerifierBackend + 'static,
        zkml_verifier: ZkmlVerifier,
    ) -> Self {
        Self {
            chain: InferenceChain::new(),
            tee_verifier: Box::new(tee_verifier),
            zkml_verifier: Arc::new(zkml_verifier),
            trusted_afir_keys: Vec::new(),
            replay_guard: None,
            clock: Box::new(system_unix_secs),
        }
    }

    pub fn with_trusted_afir_keys(mut self, trusted_afir_keys: Vec<MlDsa65PublicKey>) -> Self {
        self.trusted_afir_keys = trusted_afir_keys;
        self
    }

    /// Enables stateful AFiR replay protection (timestamp window, nonce uniqueness,
    /// and monotonic sequence numbers) using the provided policy and clock source.
    pub fn with_replay_policy_and_clock(
        mut self,
        policy: AfirReplayPolicy,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        self.replay_guard = Some(AfirReplayGuard::new(policy));
        self.clock = Box::new(clock);
        self
    }

    /// Computes the candidate `inference_root` for the next step without mutating
    /// the underlying [`InferenceChain`].
    pub fn preview_next_root(&self, input_digest: Digest32, output_digest: Digest32) -> Digest32 {
        self.chain.preview_append_root(input_digest, output_digest)
    }

    fn verify_afir_bindings(
        &mut self,
        receipt: &AfirReceipt,
        session_id: &str,
        input_digest: &Digest32,
        output_digest: &Digest32,
        candidate_root: &Digest32,
    ) -> Result<(), RoutingError> {
        AfirVerifier::verify_offline(receipt, &self.trusted_afir_keys)?;

        if receipt.session_id != session_id {
            return Err(RoutingError::AfirBindingMismatch {
                field: "session_id",
                expected: session_id.to_string(),
                actual: receipt.session_id.clone(),
            });
        }
        if receipt.input_digest != *input_digest {
            return Err(RoutingError::AfirBindingMismatch {
                field: "input_digest",
                expected: format!("{input_digest:?}"),
                actual: format!("{:?}", receipt.input_digest),
            });
        }
        if receipt.output_digest != *output_digest {
            return Err(RoutingError::AfirBindingMismatch {
                field: "output_digest",
                expected: format!("{output_digest:?}"),
                actual: format!("{:?}", receipt.output_digest),
            });
        }
        if receipt.inference_root != *candidate_root {
            return Err(RoutingError::AfirBindingMismatch {
                field: "inference_root",
                expected: format!("{candidate_root:?}"),
                actual: format!("{:?}", receipt.inference_root),
            });
        }
        if let Some(ref mut guard) = self.replay_guard {
            let now = (self.clock)();
            guard.check_receipt(receipt, now)?;
            guard.record_accepted(receipt);
        }
        Ok(())
    }

    /// Verify `proof` against the candidate `inference_root` and, only if verification
    /// succeeds, append the step to `InferenceChain` and emit a [`RoutedInferenceEnvelope`].
    pub fn route_inference(
        &mut self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        let candidate_root = self.chain.preview_append_root(input_digest, output_digest);

        let (route, verified_artifact) = match proof {
            AttestationProof::Afir(receipt) => {
                self.verify_afir_bindings(
                    &receipt,
                    session_id,
                    &input_digest,
                    &output_digest,
                    &candidate_root,
                )?;
                (
                    ProvenanceRoute::AfirDefault,
                    VerifiedProofArtifact::Afir(receipt),
                )
            }
            AttestationProof::Tee(quote) => {
                let verified = self.tee_verifier.verify_quote(&quote, &candidate_root)?;
                (
                    ProvenanceRoute::TeeAccelerated,
                    VerifiedProofArtifact::Tee(Box::new(verified)),
                )
            }
            AttestationProof::Zkml(zkml_proof) => {
                self.zkml_verifier
                    .verify(&zkml_proof, &input_digest, &output_digest)?;
                (
                    ProvenanceRoute::ZkmlCertified,
                    VerifiedProofArtifact::Zkml(zkml_proof),
                )
            }
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            } => {
                let verified_tee = self
                    .tee_verifier
                    .verify_quote(&tee_quote, &candidate_root)?;
                self.zkml_verifier
                    .verify(&zkml_proof, &input_digest, &output_digest)?;
                (
                    ProvenanceRoute::DualTeeZkml,
                    VerifiedProofArtifact::DualTeeZkml {
                        tee: Box::new(verified_tee),
                        zkml: zkml_proof,
                    },
                )
            }
        };

        let committed_root = self.chain.append_step(input_digest, output_digest);
        debug_assert_eq!(committed_root, candidate_root);

        Ok(RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root: committed_root,
            proof: verified_artifact,
        })
    }

    /// Async variant of [`Self::route_inference`] for callers running inside a Tokio runtime.
    /// Offloads heavy ZKML SNARK verification via `tokio::task::spawn_blocking` so it never
    /// blocks consensus or P2P I/O tasks.
    pub async fn route_inference_async(
        &mut self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        let candidate_root = self.chain.preview_append_root(input_digest, output_digest);

        let (route, verified_artifact) = match proof {
            AttestationProof::Afir(receipt) => {
                self.verify_afir_bindings(
                    &receipt,
                    session_id,
                    &input_digest,
                    &output_digest,
                    &candidate_root,
                )?;
                (
                    ProvenanceRoute::AfirDefault,
                    VerifiedProofArtifact::Afir(receipt),
                )
            }
            AttestationProof::Tee(quote) => {
                let verified = self
                    .tee_verifier
                    .verify_quote_async(&quote, &candidate_root)
                    .await?;
                (
                    ProvenanceRoute::TeeAccelerated,
                    VerifiedProofArtifact::Tee(Box::new(verified)),
                )
            }
            AttestationProof::Zkml(zkml_proof) => {
                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                tokio::task::spawn_blocking(move || {
                    verifier.verify(&proof_clone, &input_digest, &output_digest)
                })
                .await
                .map_err(|e| {
                    RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                        reason: format!("tarefa ZKML cancelada: {e}"),
                    })
                })??;
                (
                    ProvenanceRoute::ZkmlCertified,
                    VerifiedProofArtifact::Zkml(zkml_proof),
                )
            }
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            } => {
                let verified_tee = self
                    .tee_verifier
                    .verify_quote_async(&tee_quote, &candidate_root)
                    .await?;

                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                tokio::task::spawn_blocking(move || {
                    verifier.verify(&proof_clone, &input_digest, &output_digest)
                })
                .await
                .map_err(|e| {
                    RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                        reason: format!("tarefa ZKML cancelada: {e}"),
                    })
                })??;

                (
                    ProvenanceRoute::DualTeeZkml,
                    VerifiedProofArtifact::DualTeeZkml {
                        tee: Box::new(verified_tee),
                        zkml: zkml_proof,
                    },
                )
            }
        };

        let committed_root = self.chain.append_step(input_digest, output_digest);
        debug_assert_eq!(committed_root, candidate_root);

        Ok(RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root: committed_root,
            proof: verified_artifact,
        })
    }

    /// Mandatory critical-inference entrypoint: rejects any single-layer proof and requires
    /// [`AttestationProof::DualTeeZkml`] (both Intel TDX attestation AND real ZKML SNARK).
    pub async fn route_critical_inference_async(
        &mut self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        match proof {
            AttestationProof::DualTeeZkml { .. } => {
                self.route_inference_async(session_id, input_digest, output_digest, proof)
                    .await
            }
            _ => Err(RoutingError::CriticalRouteRequiresDualProof),
        }
    }

    pub fn current_inference_root(&self) -> Digest32 {
        self.chain.compute_root()
    }

    pub fn chain_len(&self) -> usize {
        self.chain.len()
    }
}

impl Default for SemanticInferenceRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::signer::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_spice::{ZkmlBackend, INTEL_TDX_VENDOR};

    const TEST_TS: u64 = 1_770_000_000;
    const TEST_NONCE: [u8; 16] = [0x11; 16];

    fn make_valid_afir_receipt(
        router: &SemanticInferenceRouter,
        signer: &AfirSigner,
        session_id: &str,
        in_d: Digest32,
        out_d: Digest32,
    ) -> AfirReceipt {
        let candidate_root = router.preview_next_root(in_d, out_d);
        signer
            .issue_receipt(
                session_id,
                1,
                TEST_TS,
                TEST_NONCE,
                "bafk2-blake3-llama3-weights",
                in_d,
                out_d,
                candidate_root,
            )
            .expect("valid receipt")
    }

    #[test]
    fn routes_verified_afir_receipt_and_attaches_artifact() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let mut router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let receipt = make_valid_afir_receipt(&router, &signer, "sess-afir", in_d, out_d);
        let expected_root = receipt.inference_root;

        let env = router
            .route_inference(
                "sess-afir",
                in_d,
                out_d,
                AttestationProof::Afir(receipt.clone()),
            )
            .expect("valid AFiR receipt should route");

        assert_eq!(env.route, ProvenanceRoute::AfirDefault);
        assert_eq!(env.session_id, "sess-afir");
        assert_eq!(env.inference_root, expected_root);
        assert_eq!(env.proof, VerifiedProofArtifact::Afir(receipt));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), expected_root);
    }

    #[test]
    fn rejects_untrusted_afir_receipt_without_mutating_chain() {
        let trusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let untrusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let mut router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![trusted_signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let untrusted = make_valid_afir_receipt(&router, &untrusted_signer, "sess-1", in_d, out_d);

        let err = router
            .route_inference("sess-1", in_d, out_d, AttestationProof::Afir(untrusted))
            .expect_err("untrusted AFiR receipt must fail");

        assert!(matches!(
            err,
            RoutingError::AfirVerification(AfirVerificationError::UntrustedSigner)
        ));
        assert_eq!(router.chain_len(), 0);
    }

    #[test]
    fn rejects_tampered_afir_receipt_without_mutating_chain() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let mut router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let mut tampered = make_valid_afir_receipt(&router, &signer, "sess-1", in_d, out_d);
        tampered.output_digest = arkhe_core::hash_blake3(b"tampered");

        let err = router
            .route_inference("sess-1", in_d, out_d, AttestationProof::Afir(tampered))
            .expect_err("tampered AFiR receipt must fail");

        assert!(matches!(err, RoutingError::AfirVerification(_)));
        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_afir_binding_mismatches_without_mutating_chain() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let mut router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        // Wrong session_id (validly signed for a different session)
        let wrong_session = make_valid_afir_receipt(&router, &signer, "sess-other", in_d, out_d);
        assert!(matches!(
            router.route_inference(
                "sess-expected",
                in_d,
                out_d,
                AttestationProof::Afir(wrong_session)
            ),
            Err(RoutingError::AfirBindingMismatch {
                field: "session_id",
                ..
            })
        ));

        // Wrong inference_root (validly signed for Digest32::ZERO)
        let wrong_root = signer
            .issue_receipt(
                "sess-expected",
                1,
                TEST_TS,
                TEST_NONCE,
                "bafk2-weights",
                in_d,
                out_d,
                Digest32::ZERO,
            )
            .unwrap();
        assert!(matches!(
            router.route_inference(
                "sess-expected",
                in_d,
                out_d,
                AttestationProof::Afir(wrong_root)
            ),
            Err(RoutingError::AfirBindingMismatch {
                field: "inference_root",
                ..
            })
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_forged_tee_quotes_and_unsupported_vendors_without_mutating_chain() {
        let mut router = SemanticInferenceRouter::new();
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let sev_snp_stub = TeeQuote {
            vendor: "AMD-SEV-SNP".into(),
            enclave_measurement: Digest32::ZERO,
            report_data: candidate_root,
            raw_quote: b"forged-quote-stub".to_vec(),
        };
        assert!(matches!(
            router.route_inference("sess-tee", in_d, out_d, AttestationProof::Tee(sev_snp_stub)),
            Err(RoutingError::TeeVerification(
                TeeVerificationError::UnsupportedVendor { .. }
            ))
        ));

        let tdx_forged = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: candidate_root,
            raw_quote: b"not-a-valid-tdx-quote".to_vec(),
        };
        assert!(matches!(
            router.route_inference("sess-tee", in_d, out_d, AttestationProof::Tee(tdx_forged)),
            Err(RoutingError::TeeVerification(_))
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_unimplemented_zkml_proofs_without_mutating_chain() {
        let mut router = SemanticInferenceRouter::with_verifiers(
            TeeQuoteVerifier::strict_default(),
            ZkmlVerifier::fail_closed(),
        );
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let model_commit = arkhe_core::hash_blake3(b"model");

        let mut buf = Vec::new();
        buf.extend_from_slice(model_commit.as_bytes());
        buf.extend_from_slice(in_d.as_bytes());
        buf.extend_from_slice(out_d.as_bytes());
        let forged_zkml = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes: arkhe_core::hash_blake3(&buf).as_bytes().to_vec(),
        };

        assert!(matches!(
            router.route_inference("sess-zk", in_d, out_d, AttestationProof::Zkml(forged_zkml)),
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { .. }
            ))
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn routes_zkml_when_real_backend_accepts_and_attaches_proof() {
        struct AcceptingBackend;
        impl ZkmlBackend for AcceptingBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                Ok(())
            }
        }

        let mut router = SemanticInferenceRouter::with_verifiers(
            TeeQuoteVerifier::strict_default(),
            ZkmlVerifier::with_backend(AcceptingBackend),
        );
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let expected_root = router.preview_next_root(in_d, out_d);

        let zkml_proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: arkhe_core::hash_blake3(b"model"),
            proof_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let env = router
            .route_inference(
                "sess-zk-ok",
                in_d,
                out_d,
                AttestationProof::Zkml(zkml_proof.clone()),
            )
            .expect("custom backend should accept");

        assert_eq!(env.route, ProvenanceRoute::ZkmlCertified);
        assert_eq!(env.inference_root, expected_root);
        assert_eq!(env.proof, VerifiedProofArtifact::Zkml(zkml_proof));
        assert_eq!(router.chain_len(), 1);
    }

    struct TestVerifiedTdxBackend;

    #[async_trait::async_trait]
    impl TeeVerifierBackend for TestVerifiedTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            if quote.vendor != INTEL_TDX_VENDOR {
                return Err(TeeVerificationError::UnsupportedVendor {
                    vendor: quote.vendor.clone(),
                });
            }
            if quote.report_data != *expected_inference_root {
                return Err(TeeVerificationError::ClaimedReportDataMismatch {
                    expected: *expected_inference_root,
                    claimed: quote.report_data,
                });
            }
            if quote.raw_quote != b"VALID_TEST_TDX_QUOTE" {
                return Err(TeeVerificationError::EmptyQuote);
            }
            Ok(VerifiedTeeAttestation {
                vendor: INTEL_TDX_VENDOR.to_string(),
                quote_version: 4,
                report_kind: arkhe_tee::TdReportKind::Td10,
                mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
                rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
                report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                    expected_inference_root.as_bytes(),
                )),
                tcb_status: "UpToDate".into(),
                advisory_ids: vec![],
                collateral_source: arkhe_tee::CollateralSource::LocalCache {
                    path: "test-cache".into(),
                },
                collateral_validity: arkhe_tee::CollateralValidity::Fresh,
                degraded: false,
                verified_at_unix_us: 1_770_000_000_000_000,
                quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
            })
        }
    }

    #[cfg(feature = "zkml-halo2")]
    mod router_halo2_fixture {
        use arkhe_core::Digest32;
        use arkhe_spice::halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use arkhe_spice::halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use arkhe_spice::halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, Instance, Selector,
        };
        use arkhe_spice::halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
        use arkhe_spice::halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use arkhe_spice::halo2_axiom::poly::Rotation;
        use arkhe_spice::halo2_axiom::transcript::{
            Blake2bWrite, Challenge255, TranscriptWriterBuffer,
        };
        use arkhe_spice::halo2_axiom::SerdeFormat;
        use arkhe_spice::{
            encode_halo2_kzg_v3_proof, halo2_public_instances, Halo2CeremonySrs,
            Halo2ModelArtifact, Halo2ModelRegistry, Halo2VerifiedArtifact, ZkmlProof,
        };
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        const TEST_K: u32 = 5;

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct LinearParams {
            pub w0: u64,
            pub w1: u64,
            pub bias: u64,
        }

        impl Default for LinearParams {
            fn default() -> Self {
                Self {
                    w0: 7,
                    w1: 11,
                    bias: 5,
                }
            }
        }

        #[derive(Clone, Debug)]
        pub struct LinearConfig {
            a: Column<Advice>,
            b: Column<Advice>,
            c: Column<Advice>,
            fixed: Column<Fixed>,
            s_mac: Selector,
            instance: Column<Instance>,
        }

        /// Circuito de teste de camada linear quantizada `y = w0*x0 + w1*x1 + bias`.
        #[derive(Clone)]
        pub struct RouterLinearCircuit {
            pub params: LinearParams,
            pub x0: u64,
            pub x1: u64,
        }

        fn u128_pair_digest(lo: u128, hi: u128) -> Digest32 {
            let mut b = [0u8; 32];
            b[..16].copy_from_slice(&lo.to_le_bytes());
            b[16..].copy_from_slice(&hi.to_le_bytes());
            Digest32(b)
        }

        impl RouterLinearCircuit {
            pub fn digests(
                params: &LinearParams,
                x0: u64,
                x1: u64,
            ) -> (Digest32, Digest32, Digest32) {
                let m_lo = (params.w0 as u128) + ((params.w1 as u128) << 32);
                let m_hi = params.bias as u128;
                let i_lo = x0 as u128;
                let i_hi = x1 as u128;
                let y = (params.w0 as u128) * (x0 as u128)
                    + (params.w1 as u128) * (x1 as u128)
                    + (params.bias as u128);
                let o_lo = y;
                let o_hi = y + (params.bias as u128);
                (
                    u128_pair_digest(m_lo, m_hi),
                    u128_pair_digest(i_lo, i_hi),
                    u128_pair_digest(o_lo, o_hi),
                )
            }
        }

        impl Circuit<Fr> for RouterLinearCircuit {
            type Config = LinearConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = LinearParams;

            fn without_witnesses(&self) -> Self {
                Self {
                    params: self.params.clone(),
                    x0: 0,
                    x1: 0,
                }
            }

            fn params(&self) -> Self::Params {
                self.params.clone()
            }

            fn configure_with_params(
                meta: &mut ConstraintSystem<Fr>,
                _params: Self::Params,
            ) -> Self::Config {
                let a = meta.advice_column();
                let b = meta.advice_column();
                let c = meta.advice_column();
                let fixed = meta.fixed_column();
                let instance = meta.instance_column();
                let s_mac = meta.selector();

                meta.enable_equality(a);
                meta.enable_equality(b);
                meta.enable_equality(c);
                meta.enable_equality(fixed);
                meta.enable_equality(instance);

                // c = a * fixed + b
                meta.create_gate("linear_mac", |meta| {
                    let s = meta.query_selector(s_mac);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let f = meta.query_fixed(fixed, Rotation::cur());
                    vec![s * (a * f + b - c)]
                });

                LinearConfig {
                    a,
                    b,
                    c,
                    fixed,
                    s_mac,
                    instance,
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                Self::configure_with_params(meta, Self::Params::default())
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), PlonkError> {
                let cells = layouter.assign_region(
                    || "router_linear_layer",
                    |mut region| {
                        let w0 = Fr::from(self.params.w0);
                        let w1 = Fr::from(self.params.w1);
                        let bias = Fr::from(self.params.bias);
                        let x0 = Fr::from(self.x0);
                        let x1 = Fr::from(self.x1);

                        // Row 0: t0 = x0 * w0 + bias
                        config.s_mac.enable(&mut region, 0)?;
                        let x0_c = region.assign_advice(config.a, 0, Value::known(x0));
                        let b0_c = region.assign_advice(config.b, 0, Value::known(bias));
                        let bias_fixed = region.assign_fixed(config.fixed, 4, bias);
                        region.constrain_equal(b0_c.cell(), bias_fixed);
                        region.assign_fixed(config.fixed, 0, w0);
                        let t0_val = x0 * w0 + bias;
                        let t0 = region.assign_advice(config.c, 0, Value::known(t0_val));

                        // Row 1: y = x1 * w1 + t0
                        config.s_mac.enable(&mut region, 1)?;
                        let x1_c = region.assign_advice(config.a, 1, Value::known(x1));
                        t0.copy_advice(&mut region, config.b, 1);
                        region.assign_fixed(config.fixed, 1, w1);
                        let y_val = x1 * w1 + t0_val;
                        let y_c = region.assign_advice(config.c, 1, Value::known(y_val));

                        // Row 2: o_hi = y * 1 + bias
                        config.s_mac.enable(&mut region, 2)?;
                        y_c.copy_advice(&mut region, config.a, 2);
                        b0_c.copy_advice(&mut region, config.b, 2);
                        region.assign_fixed(config.fixed, 2, Fr::one());
                        let o_hi_c = region.assign_advice(config.c, 2, Value::known(y_val + bias));

                        let m_lo =
                            region.assign_fixed(config.fixed, 3, w0 + Fr::from(1u64 << 32) * w1);

                        Ok([
                            m_lo,
                            bias_fixed,
                            x0_c.cell(),
                            x1_c.cell(),
                            y_c.cell(),
                            o_hi_c.cell(),
                        ])
                    },
                )?;
                for (row, cell) in cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell, config.instance, row);
                }
                Ok(())
            }
        }

        pub fn build_verified_fixture(
            params: LinearParams,
            x0: u64,
            x1: u64,
        ) -> (
            Halo2CeremonySrs,
            Halo2ModelRegistry,
            ZkmlProof,
            Digest32,
            Digest32,
            Digest32,
        ) {
            let rng = StdRng::from_seed([0x77; 32]);
            let params_kzg = ParamsKZG::<Bn256>::setup(TEST_K, rng);
            let mut srs_bytes = Vec::new();
            params_kzg
                .write_custom(&mut srs_bytes, SerdeFormat::RawBytes)
                .unwrap();
            let srs_digest = Halo2ModelArtifact::compute_srs_digest(&srs_bytes);
            let srs = Halo2CeremonySrs::from_bytes(&srs_bytes, srs_digest).unwrap();

            let empty = RouterLinearCircuit {
                params: params.clone(),
                x0: 0,
                x1: 0,
            };
            let vk = keygen_vk(&params_kzg, &empty).unwrap();
            let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
            let vk_digest = Halo2ModelArtifact::compute_vk_digest(&vk_bytes);
            let pk = keygen_pk(&params_kzg, vk, &empty).unwrap();

            let (model_commitment, in_d, out_d) = RouterLinearCircuit::digests(&params, x0, x1);
            let artifact = Halo2ModelArtifact {
                model_commitment,
                vk_digest,
                vk_bytes,
                circuit_k: TEST_K,
                srs_digest,
            };
            let verified = Halo2VerifiedArtifact::from_artifact::<RouterLinearCircuit>(
                &artifact,
                params.clone(),
            )
            .unwrap();
            let registry = Halo2ModelRegistry::new(vec![verified]).unwrap();

            let circuit = RouterLinearCircuit { params, x0, x1 };
            let instances = halo2_public_instances(&model_commitment, &in_d, &out_d);
            let instance_slices: &[&[Fr]] = &[&instances];
            let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
            create_proof::<
                KZGCommitmentScheme<Bn256>,
                ProverSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                _,
                Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                _,
            >(
                &params_kzg,
                &pk,
                &[circuit],
                &[instance_slices],
                StdRng::from_seed([0x88; 32]),
                &mut transcript,
            )
            .unwrap();
            let proof =
                encode_halo2_kzg_v3_proof(model_commitment, vk_digest, &transcript.finalize())
                    .unwrap();

            (srs, registry, proof, model_commitment, in_d, out_d)
        }
    }

    #[cfg(feature = "zkml-halo2")]
    #[tokio::test]
    async fn dual_tee_zkml_enforces_both_layers_and_accepts_valid_composite_proof() {
        let (srs, registry, valid_zkml, _model_commit, in_d, out_d) =
            router_halo2_fixture::build_verified_fixture(
                router_halo2_fixture::LinearParams::default(),
                4,
                9,
            );
        let mut router =
            SemanticInferenceRouter::with_halo2_kzg(TestVerifiedTdxBackend, srs.clone(), registry)
                .expect("router Halo2 deve inicializar");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // Registro vazio DEVE falhar de forma fechada mesmo com TEE válido + prova Halo2-KZG válida
        let mut empty_registry_router = SemanticInferenceRouter::with_halo2_kzg(
            TestVerifiedTdxBackend,
            srs.clone(),
            arkhe_spice::Halo2ModelRegistry::empty(),
        )
        .expect("router vazio inicializa em modo fail-closed");
        assert!(matches!(
            empty_registry_router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: valid_zkml.clone(),
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(empty_registry_router.chain_len(), 0);

        // Prova de camada única (TEE ou ZKML isolado) DEVE ser rejeitada na rota crítica
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::Tee(valid_tee.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::Zkml(valid_zkml.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));
        assert_eq!(router.chain_len(), 0);

        // TEE válido + ZKML adulterado DEVE falhar de forma fechada sem mutar a cadeia
        let mut bad_zkml = valid_zkml.clone();
        let last_idx = bad_zkml.proof_bytes.len() - 1;
        bad_zkml.proof_bytes[last_idx] ^= 0xFF;
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: bad_zkml,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(_))
        ));
        assert_eq!(router.chain_len(), 0);

        // TEE forjado + ZKML válido DEVE falhar de forma fechada sem mutar a cadeia
        let mut bad_tee = valid_tee.clone();
        bad_tee.raw_quote = b"FORGED_TDX".to_vec();
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: bad_tee,
                        zkml_proof: valid_zkml.clone(),
                    }
                )
                .await,
            Err(RoutingError::TeeVerification(_))
        ));
        assert_eq!(router.chain_len(), 0);

        // TEE válido + prova real Halo2-KZG v3 válida DEVE ter sucesso e avançar a cadeia
        let env = router
            .route_critical_inference_async(
                "sess-crit",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote: valid_tee,
                    zkml_proof: valid_zkml,
                },
            )
            .await
            .expect("prova DualTeeZkml válida deve ter sucesso");

        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert!(matches!(
            env.proof,
            VerifiedProofArtifact::DualTeeZkml { .. }
        ));
        assert_eq!(router.chain_len(), 1);
    }

    #[tokio::test]
    async fn dual_tee_zkml_enforces_both_layers_with_explicit_test_backend() {
        struct ExactTestZkmlBackend {
            expected_bytes: Vec<u8>,
        }
        impl ZkmlBackend for ExactTestZkmlBackend {
            fn verify(
                &self,
                proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                if proof.proof_bytes == self.expected_bytes {
                    Ok(())
                } else {
                    Err(ZkmlError::VerificationFailed {
                        reason: "prova de teste adulterada".into(),
                    })
                }
            }
        }

        let valid_bytes = b"TEST_ONLY_COMPOSITE_ZKML_TOKEN".to_vec();
        let mut router = SemanticInferenceRouter::with_backends(
            TestVerifiedTdxBackend,
            ZkmlVerifier::with_backend(ExactTestZkmlBackend {
                expected_bytes: valid_bytes.clone(),
            }),
        );
        let in_d = arkhe_core::hash_blake3(b"critical-prompt");
        let out_d = arkhe_core::hash_blake3(b"critical-completion");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let valid_zkml = ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: valid_bytes,
        };

        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::Tee(valid_tee.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));

        let mut bad_zkml = valid_zkml.clone();
        bad_zkml.proof_bytes[0] ^= 0xFF;
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: bad_zkml,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(_))
        ));
        assert_eq!(router.chain_len(), 0);

        let env = router
            .route_critical_inference_async(
                "sess-crit",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote: valid_tee,
                    zkml_proof: valid_zkml,
                },
            )
            .await
            .expect("prova composta com backend de teste explícito deve ter sucesso");

        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert_eq!(router.chain_len(), 1);
    }

    #[test]
    fn default_router_rejects_forged_blake3_halo2_v1_payload() {
        let mut router = SemanticInferenceRouter::new();
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let in_d = arkhe_core::hash_blake3(b"prompt-forjado");
        let out_d = arkhe_core::hash_blake3(b"saida-forjada");
        let vk_digest = arkhe_core::hash_blake3(b"attacker-vk");
        let commitment = b"forged-halo2-commitment-bytes-32";

        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"ARKHE:ZKML:HALO2:v1:");
        transcript.extend_from_slice(vk_digest.as_bytes());
        transcript.extend_from_slice(model_commit.as_bytes());
        transcript.extend_from_slice(in_d.as_bytes());
        transcript.extend_from_slice(out_d.as_bytes());
        transcript.extend_from_slice(&(commitment.len() as u32).to_be_bytes());
        transcript.extend_from_slice(commitment);
        let forged_tag = arkhe_core::hash_blake3(&transcript);

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment.len());
        proof_bytes.extend_from_slice(b"ARKHE-HALO2-v1");
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(forged_tag.as_bytes());
        proof_bytes.extend_from_slice(commitment);

        let forged_proof = ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        let result = router.route_inference(
            "sess-forged-halo2-v1",
            in_d,
            out_d,
            AttestationProof::Zkml(forged_proof),
        );
        assert!(
            matches!(result, Err(RoutingError::ZkmlVerification(_))),
            "roteador padrão deve rejeitar payload ARKHE-HALO2-v1 forjado com BLAKE3: {result:?}"
        );
        assert_eq!(router.chain_len(), 0);
    }
}
