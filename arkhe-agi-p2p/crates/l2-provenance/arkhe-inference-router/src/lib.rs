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

    #[tokio::test]
    async fn dual_tee_zkml_enforces_both_layers_and_accepts_valid_composite_proof() {
        let mut router = SemanticInferenceRouter::with_backends(
            TestVerifiedTdxBackend,
            ZkmlVerifier::with_backend(arkhe_spice::Halo2ZkmlBackend::default()),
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
        let valid_zkml = arkhe_spice::Halo2ZkmlBackend::generate_proof(
            arkhe_core::hash_blake3(b"halo2-test-vk"),
            model_commit,
            in_d,
            out_d,
            b"halo2-kzg-test-commitment-32byte",
        );

        // Single-layer TEE-only or ZKML-only MUST be rejected by critical route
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

        // Valid TEE + tampered ZKML MUST fail closed without mutating chain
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

        // Forged TEE + valid ZKML MUST fail closed without mutating chain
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

        // Valid TEE + valid real Halo2-KZG ZKML MUST succeed and advance chain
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
            .expect("valid DualTeeZkml proof must succeed");

        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert!(matches!(
            env.proof,
            VerifiedProofArtifact::DualTeeZkml { .. }
        ));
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
