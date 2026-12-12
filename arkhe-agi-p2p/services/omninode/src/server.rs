use crate::storage::ChunkStorage;
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustPolicy, RsiAdmissionCertificate};
use arkhe_omninode_client::CidV1;
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OmniNodeAdmissionError {
    #[error("política de confiança do gateway L4 não configurada (falha fechada)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão do gateway ausente (falha fechada)")]
    MissingAdmissionCertificate,
    #[error("CID do bloco de pesos não corresponde ao resumo BLAKE3 dos dados")]
    CidDigestMismatch,
    #[error("falha na verificação do certificado do gateway L4: {0}")]
    InvalidCertificate(#[from] CryptoError),
}

pub struct OmniNodeServer {
    pub storage: ChunkStorage,
    pub port: u16,
    pub gateway_policy: GatewayTrustPolicy,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self {
            storage,
            port,
            gateway_policy: GatewayTrustPolicy::default(),
        }
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Admits a model weight chunk into `ChunkStorage` ONLY if accompanied by valid
    /// hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s) and
    /// if `cid` matches the BLAKE3 digest of `data`.
    pub fn admit_weight_chunk(
        &self,
        cid: CidV1,
        data: Vec<u8>,
        certificates: &[RsiAdmissionCertificate],
        expected_proposal_id: &Digest32,
        expected_final_accumulator_hash: &Digest32,
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<(), OmniNodeAdmissionError> {
        if self.gateway_policy.trusted_gateways.is_empty()
            || self.gateway_policy.required_quorum == 0
        {
            return Err(OmniNodeAdmissionError::GatewayTrustUnconfigured);
        }
        if certificates.is_empty() {
            return Err(OmniNodeAdmissionError::MissingAdmissionCertificate);
        }

        let computed_cid = CidV1::from_bytes(&data);
        if computed_cid != cid {
            return Err(OmniNodeAdmissionError::CidDigestMismatch);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            expected_proposal_id,
            expected_final_accumulator_hash,
            expected_delta_bundle_digest,
        )?;

        self.storage.put(cid, data);
        Ok(())
    }

    pub async fn run(&self) {
        println!("OmniNode server listening on 0.0.0.0:{}", self.port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn make_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustRoot) {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        let root = GatewayTrustRoot {
            gateway_id: "gw-omni-1".into(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, root)
    }

    #[test]
    fn test_omninode_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let weights = b"rsi-v3.3-verified-weight-tensor-chunk".to_vec();
        let cid = CidV1::from_bytes(&weights);
        let prop_id = arkhe_core::hash_blake3(b"proposal-1");
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let cert = RsiAdmissionCertificate::issue(
            prop_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-omni-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();

        // 1. Default server (unconfigured trust policy) fails closed
        let unconfigured = OmniNodeServer::new(ChunkStorage::new(), 9001);
        assert_eq!(
            unconfigured.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                std::slice::from_ref(&cert),
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::GatewayTrustUnconfigured)
        );
        assert!(unconfigured.storage.get(&cid).is_none());

        // 2. Configured server rejects missing certificate and leaves storage empty
        let server = OmniNodeServer::new(ChunkStorage::new(), 9001)
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                &[],
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::MissingAdmissionCertificate)
        );
        assert!(server.storage.get(&cid).is_none());

        // 3. Corrupted weight chunk fails CID check
        let mut corrupted = weights.clone();
        corrupted[0] ^= 0xFF;
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                corrupted,
                std::slice::from_ref(&cert),
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::CidDigestMismatch)
        );
        assert!(server.storage.get(&cid).is_none());

        // 4. Valid certificate admits weight chunk into storage
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                &[cert],
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Ok(())
        );
        assert_eq!(server.storage.get(&cid), Some(weights));
    }
}
