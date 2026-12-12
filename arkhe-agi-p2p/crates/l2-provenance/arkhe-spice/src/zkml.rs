use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical proof system identifier for the real Halo2-KZG BN256 SNARK backend.
pub const HALO2_KZG_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Optional ZKML proof (strong mathematical certainty, heavy ~1000x overhead).
/// Used selectively for high-risk verification chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // e.g., "Halo2-KZG"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Typed fail-closed errors returned by [`ZkmlVerifier`] and [`ZkmlBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZkmlError {
    #[error("os bytes da prova ZKML estão vazios")]
    EmptyProof,

    #[error("sistema de prova ZKML '{proof_system}' não está implementado; falhando de forma fechada")]
    UnimplementedProofSystem { proof_system: String },

    #[error("falha na verificação da prova ZKML: {reason}")]
    VerificationFailed { reason: String },
}

/// Pluggable cryptographic verifier backend for ZKML proof systems (e.g. Halo2).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Default fail-closed backend used until a real SNARK verifier is wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedZkmlBackend;

impl ZkmlBackend for FailClosedZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        _input_digest: &Digest32,
        _output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        Err(ZkmlError::UnimplementedProofSystem {
            proof_system: proof.proof_system.clone(),
        })
    }
}

#[cfg(feature = "zkml-halo2")]
mod halo2_kzg {
    use super::*;
    use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
    use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
    use halo2_axiom::plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error as PlonkError, Instance, ProvingKey, Selector, VerifyingKey,
    };
    use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
    use halo2_axiom::poly::kzg::multiopen::{ProverGWC, VerifierGWC};
    use halo2_axiom::poly::kzg::strategy::SingleStrategy;
    use halo2_axiom::poly::Rotation;
    use halo2_axiom::transcript::{
        Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
    };
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::sync::OnceLock;

    const CIRCUIT_K: u32 = 5;
    const DETERMINISTIC_SRS_SEED: u64 = 0x4152_4B48_455A_4B4D; // "ARKHEZKM"
    const DOMAIN_SEP: u64 = 0x4152_4B48_0001;

    fn digest_to_limbs(d: &Digest32) -> (Fr, Fr) {
        let bytes = d.as_bytes();
        let w0 = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
        let w1 = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
        let w2 = u64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
        let w3 = u64::from_le_bytes(bytes[24..32].try_into().expect("8 bytes"));
        (Fr::from_raw([w0, w1, 0, 0]), Fr::from_raw([w2, w3, 0, 0]))
    }

    fn compute_binding_tag(
        model_lo: Fr,
        model_hi: Fr,
        input_lo: Fr,
        input_hi: Fr,
        output_lo: Fr,
        output_hi: Fr,
    ) -> Fr {
        let one = Fr::one();
        let term1 = (model_lo + one) * (input_lo + one);
        let term2 = (model_hi + one) * (input_hi + one);
        let term3 = output_lo * output_hi;
        term1 + term2 + term3 + Fr::from(DOMAIN_SEP)
    }

    fn public_instances(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Vec<Fr> {
        let (m_lo, m_hi) = digest_to_limbs(model_commitment);
        let (i_lo, i_hi) = digest_to_limbs(input_digest);
        let (o_lo, o_hi) = digest_to_limbs(output_digest);
        let tag = compute_binding_tag(m_lo, m_hi, i_lo, i_hi, o_lo, o_hi);
        vec![m_lo, m_hi, i_lo, i_hi, o_lo, o_hi, tag]
    }

    #[derive(Clone, Debug)]
    struct InferenceBindingConfig {
        a: Column<Advice>,
        b: Column<Advice>,
        c: Column<Advice>,
        instance: Column<Instance>,
        s_mul: Selector,
        s_add: Selector,
    }

    #[derive(Clone, Default)]
    struct InferenceBindingCircuit {
        model_lo: Value<Fr>,
        model_hi: Value<Fr>,
        input_lo: Value<Fr>,
        input_hi: Value<Fr>,
        output_lo: Value<Fr>,
        output_hi: Value<Fr>,
    }

    impl InferenceBindingCircuit {
        fn new(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Self {
            let (m_lo, m_hi) = digest_to_limbs(model_commitment);
            let (i_lo, i_hi) = digest_to_limbs(input_digest);
            let (o_lo, o_hi) = digest_to_limbs(output_digest);
            Self {
                model_lo: Value::known(m_lo),
                model_hi: Value::known(m_hi),
                input_lo: Value::known(i_lo),
                input_hi: Value::known(i_hi),
                output_lo: Value::known(o_lo),
                output_hi: Value::known(o_hi),
            }
        }
    }

    impl Circuit<Fr> for InferenceBindingCircuit {
        type Config = InferenceBindingConfig;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            let a = meta.advice_column();
            let b = meta.advice_column();
            let c = meta.advice_column();
            let instance = meta.instance_column();
            let s_mul = meta.selector();
            let s_add = meta.selector();

            meta.enable_equality(a);
            meta.enable_equality(b);
            meta.enable_equality(c);
            meta.enable_equality(instance);

            meta.create_gate("mul", |meta| {
                let s = meta.query_selector(s_mul);
                let lhs = meta.query_advice(a, Rotation::cur());
                let rhs = meta.query_advice(b, Rotation::cur());
                let out = meta.query_advice(c, Rotation::cur());
                vec![s * (lhs * rhs - out)]
            });

            meta.create_gate("add", |meta| {
                let s = meta.query_selector(s_add);
                let lhs = meta.query_advice(a, Rotation::cur());
                let rhs = meta.query_advice(b, Rotation::cur());
                let out = meta.query_advice(c, Rotation::cur());
                vec![s * (lhs + rhs - out)]
            });

            InferenceBindingConfig {
                a,
                b,
                c,
                instance,
                s_mul,
                s_add,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), PlonkError> {
            let cells = layouter.assign_region(
                || "inference_binding",
                |mut region| {
                    let one = Value::known(Fr::one());
                    let dom = Value::known(Fr::from(DOMAIN_SEP));

                    // Row 0: m_lo + 1 = m_lo_p1
                    config.s_add.enable(&mut region, 0)?;
                    let c_m_lo = region.assign_advice(config.a, 0, self.model_lo);
                    let c_one0 = region.assign_advice(config.b, 0, one);
                    let m_lo_p1 = self.model_lo + one;
                    let c_m_lo_p1 = region.assign_advice(config.c, 0, m_lo_p1);

                    // Row 1: i_lo + 1 = i_lo_p1
                    config.s_add.enable(&mut region, 1)?;
                    let c_i_lo = region.assign_advice(config.a, 1, self.input_lo);
                    let _ = region.assign_advice(config.b, 1, one);
                    let i_lo_p1 = self.input_lo + one;
                    let c_i_lo_p1 = region.assign_advice(config.c, 1, i_lo_p1);

                    // Row 2: term1 = m_lo_p1 * i_lo_p1
                    config.s_mul.enable(&mut region, 2)?;
                    c_m_lo_p1.copy_advice(&mut region, config.a, 2);
                    c_i_lo_p1.copy_advice(&mut region, config.b, 2);
                    let term1 = m_lo_p1 * i_lo_p1;
                    let c_term1 = region.assign_advice(config.c, 2, term1);

                    // Row 3: m_hi + 1 = m_hi_p1
                    config.s_add.enable(&mut region, 3)?;
                    let c_m_hi = region.assign_advice(config.a, 3, self.model_hi);
                    c_one0.copy_advice(&mut region, config.b, 3);
                    let m_hi_p1 = self.model_hi + one;
                    let c_m_hi_p1 = region.assign_advice(config.c, 3, m_hi_p1);

                    // Row 4: i_hi + 1 = i_hi_p1
                    config.s_add.enable(&mut region, 4)?;
                    let c_i_hi = region.assign_advice(config.a, 4, self.input_hi);
                    c_one0.copy_advice(&mut region, config.b, 4);
                    let i_hi_p1 = self.input_hi + one;
                    let c_i_hi_p1 = region.assign_advice(config.c, 4, i_hi_p1);

                    // Row 5: term2 = m_hi_p1 * i_hi_p1
                    config.s_mul.enable(&mut region, 5)?;
                    c_m_hi_p1.copy_advice(&mut region, config.a, 5);
                    c_i_hi_p1.copy_advice(&mut region, config.b, 5);
                    let term2 = m_hi_p1 * i_hi_p1;
                    let c_term2 = region.assign_advice(config.c, 5, term2);

                    // Row 6: term3 = o_lo * o_hi
                    config.s_mul.enable(&mut region, 6)?;
                    let c_o_lo = region.assign_advice(config.a, 6, self.output_lo);
                    let c_o_hi = region.assign_advice(config.b, 6, self.output_hi);
                    let term3 = self.output_lo * self.output_hi;
                    let c_term3 = region.assign_advice(config.c, 6, term3);

                    // Row 7: sum12 = term1 + term2
                    config.s_add.enable(&mut region, 7)?;
                    c_term1.copy_advice(&mut region, config.a, 7);
                    c_term2.copy_advice(&mut region, config.b, 7);
                    let sum12 = term1 + term2;
                    let c_sum12 = region.assign_advice(config.c, 7, sum12);

                    // Row 8: sum123 = sum12 + term3
                    config.s_add.enable(&mut region, 8)?;
                    c_sum12.copy_advice(&mut region, config.a, 8);
                    c_term3.copy_advice(&mut region, config.b, 8);
                    let sum123 = sum12 + term3;
                    let c_sum123 = region.assign_advice(config.c, 8, sum123);

                    // Row 9: tag = sum123 + DOMAIN_SEP
                    config.s_add.enable(&mut region, 9)?;
                    c_sum123.copy_advice(&mut region, config.a, 9);
                    let _ = region.assign_advice(config.b, 9, dom);
                    let tag = sum123 + dom;
                    let c_tag = region.assign_advice(config.c, 9, tag);

                    Ok((c_m_lo, c_m_hi, c_i_lo, c_i_hi, c_o_lo, c_o_hi, c_tag))
                },
            )?;

            layouter.constrain_instance(cells.0.cell(), config.instance, 0);
            layouter.constrain_instance(cells.1.cell(), config.instance, 1);
            layouter.constrain_instance(cells.2.cell(), config.instance, 2);
            layouter.constrain_instance(cells.3.cell(), config.instance, 3);
            layouter.constrain_instance(cells.4.cell(), config.instance, 4);
            layouter.constrain_instance(cells.5.cell(), config.instance, 5);
            layouter.constrain_instance(cells.6.cell(), config.instance, 6);
            Ok(())
        }
    }

    struct Halo2KzgSetup {
        params: ParamsKZG<Bn256>,
        vk: VerifyingKey<G1Affine>,
        pk: ProvingKey<G1Affine>,
    }

    static SETUP: OnceLock<Halo2KzgSetup> = OnceLock::new();

    fn get_setup() -> &'static Halo2KzgSetup {
        SETUP.get_or_init(|| {
            let mut rng = StdRng::seed_from_u64(DETERMINISTIC_SRS_SEED);
            let params = ParamsKZG::<Bn256>::setup(CIRCUIT_K, &mut rng);
            let empty_circuit = InferenceBindingCircuit::default();
            let vk = keygen_vk(&params, &empty_circuit).expect("halo2 keygen_vk");
            let pk = keygen_pk(&params, vk.clone(), &empty_circuit).expect("halo2 keygen_pk");
            Halo2KzgSetup { params, vk, pk }
        })
    }

    /// Real Halo2-KZG SNARK prover producing proofs bound to `(model_commitment, input_digest, output_digest)`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Halo2KzgZkmlProver;

    impl Halo2KzgZkmlProver {
        pub fn prove(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Result<ZkmlProof, ZkmlError> {
            let setup = get_setup();
            let circuit =
                InferenceBindingCircuit::new(model_commitment, input_digest, output_digest);
            let instances = public_instances(model_commitment, input_digest, output_digest);
            let mut transcript = Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(
                Vec::with_capacity(1024),
            );
            let rng = rand::rngs::OsRng;

            create_proof::<
                KZGCommitmentScheme<Bn256>,
                ProverGWC<'_, Bn256>,
                Challenge255<G1Affine>,
                _,
                Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                _,
            >(
                &setup.params,
                &setup.pk,
                &[circuit],
                &[&[&instances]],
                rng,
                &mut transcript,
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("falha ao gerar prova Halo2-KZG: {e:?}"),
            })?;

            Ok(ZkmlProof {
                proof_system: HALO2_KZG_PROOF_SYSTEM.to_string(),
                model_commitment: *model_commitment,
                proof_bytes: transcript.finalize(),
            })
        }
    }

    /// Real Halo2-KZG SNARK verifier backend over BN256.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Halo2KzgZkmlBackend;

    impl Halo2KzgZkmlBackend {
        pub fn new() -> Self {
            Self
        }
    }

    impl ZkmlBackend for Halo2KzgZkmlBackend {
        fn verify(
            &self,
            proof: &ZkmlProof,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Result<(), ZkmlError> {
            if proof.proof_bytes.is_empty() {
                return Err(ZkmlError::EmptyProof);
            }
            if proof.proof_system != HALO2_KZG_PROOF_SYSTEM {
                return Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: proof.proof_system.clone(),
                });
            }

            let setup = get_setup();
            let instances =
                public_instances(&proof.model_commitment, input_digest, output_digest);
            let mut transcript =
                Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(&proof.proof_bytes);
            let strategy = SingleStrategy::new(&setup.params);

            verify_proof::<
                KZGCommitmentScheme<Bn256>,
                VerifierGWC<'_, Bn256>,
                Challenge255<G1Affine>,
                Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                SingleStrategy<'_, Bn256>,
            >(
                &setup.params,
                &setup.vk,
                strategy,
                &[&[&instances]],
                &mut transcript,
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("prova Halo2-KZG inválida: {e:?}"),
            })
        }
    }
}

#[cfg(feature = "zkml-halo2")]
pub use halo2_kzg::{Halo2KzgZkmlBackend, Halo2KzgZkmlProver};

/// Fail-closed ZKML verifier delegating to a configured [`ZkmlBackend`].
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Creates a fail-closed verifier backed by [`FailClosedZkmlBackend`].
    pub fn new() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Creates a verifier backed by the real Halo2-KZG BN256 SNARK backend.
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg() -> Self {
        Self::with_backend(Halo2KzgZkmlBackend::new())
    }

    /// Creates a verifier backed by a concrete [`ZkmlBackend`] implementation.
    pub fn with_backend(backend: impl ZkmlBackend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
        }
    }

    pub fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        self.backend.verify(proof, input_digest, output_digest)
    }
}

impl Default for ZkmlVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_verifier_fails_closed_on_forged_proofs() {
        let verifier = ZkmlVerifier::default();
        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        // Even a payload prefixed with the public hash of (model || in || out)
        // must be rejected when no real SNARK backend is configured.
        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        assert_eq!(
            verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Halo2-KZG".into(),
            })
        );
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: Vec::new(),
        };
        assert_eq!(
            verifier.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::EmptyProof)
        );
    }

    #[test]
    fn delegates_to_configured_backend() {
        struct MockBackend {
            accept: bool,
        }
        impl ZkmlBackend for MockBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                if self.accept {
                    Ok(())
                } else {
                    Err(ZkmlError::VerificationFailed {
                        reason: "invalid pairing check".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: vec![1, 2, 3],
        };

        let accepting = ZkmlVerifier::with_backend(MockBackend { accept: true });
        assert!(accepting
            .verify(&proof, &Digest32::ZERO, &Digest32::ZERO)
            .is_ok());

        let rejecting = ZkmlVerifier::with_backend(MockBackend { accept: false });
        assert_eq!(
            rejecting.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::VerificationFailed {
                reason: "invalid pairing check".into(),
            })
        );
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn halo2_kzg_proves_and_verifies_real_snark_bound_to_digests() {
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-weights-v1");
        let in_d = arkhe_core::hash_blake3(b"critical_prompt_tokens");
        let out_d = arkhe_core::hash_blake3(b"critical_output_tokens");

        let proof = Halo2KzgZkmlProver::prove(&model_commit, &in_d, &out_d)
            .expect("Halo2-KZG proof generation must succeed");
        assert_eq!(proof.proof_system, HALO2_KZG_PROOF_SYSTEM);
        assert_eq!(proof.model_commitment, model_commit);
        assert!(!proof.proof_bytes.is_empty());

        let verifier = ZkmlVerifier::halo2_kzg();
        assert!(verifier.verify(&proof, &in_d, &out_d).is_ok());

        // Tampering with input_digest must fail pairing check
        let wrong_in = arkhe_core::hash_blake3(b"tampered_prompt");
        assert!(matches!(
            verifier.verify(&proof, &wrong_in, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Tampering with output_digest must fail pairing check
        let wrong_out = arkhe_core::hash_blake3(b"tampered_output");
        assert!(matches!(
            verifier.verify(&proof, &in_d, &wrong_out),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Tampering with model_commitment must fail pairing check
        let mut wrong_model = proof.clone();
        wrong_model.model_commitment = arkhe_core::hash_blake3(b"other_model");
        assert!(matches!(
            verifier.verify(&wrong_model, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Tampering with proof bytes must fail pairing check
        let mut corrupted = proof.clone();
        corrupted.proof_bytes[0] ^= 0xFF;
        assert!(matches!(
            verifier.verify(&corrupted, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Unsupported proof_system must fail closed
        let mut wrong_sys = proof;
        wrong_sys.proof_system = "Groth16-Fake".into();
        assert!(matches!(
            verifier.verify(&wrong_sys, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem { .. })
        ));
    }
}
