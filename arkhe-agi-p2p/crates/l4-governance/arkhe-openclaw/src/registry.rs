use crate::canonical_hash_domain;
use arkhe_ann_spec::{validate_bip340_pubkey_hex, VerifiedRegistryTrustAnchor};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const GOVERNANCE_REGISTRY_DOMAIN: &str = "ARKHE:OPENCLAW:GOVERNANCE_REGISTRY:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    #[error("O chain_id do registro de governança não pode ser vazio")]
    EmptyChainId,
    #[error("O registro de governança requer pelo menos um signatário humano")]
    ZeroHumanSigners,
    #[error(
        "Limiar de quórum humano inválido: threshold ({threshold}) deve estar entre 1 e total_signers ({total_signers})"
    )]
    InvalidQuorumThreshold {
        threshold: u32,
        total_signers: usize,
    },
    #[error("Chave pública Ed25519 inválida para '{id}'")]
    InvalidEd25519Key { id: String },
    #[error("Chave pública Ed25519 duplicada para '{id}' (já registrada em '{existing_id}')")]
    DuplicateEd25519Key { id: String, existing_id: String },
    #[error(
        "O registro de governança requer pelo menos uma chave pública BIP-340 de telemetria RSI"
    )]
    EmptyTrustedRsiPubkeys,
    #[error("Chave pública BIP-340 inválida para telemetria RSI: '{pubkey}'")]
    InvalidBip340Pubkey { pubkey: String },
    #[error("Resumo canônico do registro divergente: esperado {expected}, obtido {actual}")]
    RegistryHashMismatch { expected: String, actual: String },
    #[error("Signatário humano não autorizado no registro: '{0}'")]
    UnauthorizedHumanSigner(String),
    #[error("Assinatura duplicada do signatário humano '{0}' no registro")]
    DuplicateHumanSignature(String),
    #[error("Assinatura vazia do signatário humano '{signer_id}'")]
    UnsignedRegistry { signer_id: String },
    #[error(
        "Assinatura Ed25519 malformada do signatário '{signer_id}': esperado {expected} bytes, obtido {actual}"
    )]
    MalformedSignature {
        signer_id: String,
        expected: usize,
        actual: usize,
    },
    #[error("Assinatura Ed25519 inválida do signatário humano '{signer_id}'")]
    InvalidSignature { signer_id: String },
    #[error(
        "Quórum humano insuficiente no registro de governança: {verified}/{required} assinaturas válidas"
    )]
    InsufficientHumanQuorum { verified: usize, required: usize },
    #[error(
        "Identificador de cadeia divergente na transição: esperado '{expected}', obtido '{actual}'"
    )]
    ChainIdMismatch { expected: String, actual: String },
    #[error(
        "Época do registro deve ser estritamente monotônica: época atual {previous}, candidata {candidate}"
    )]
    NonMonotonicEpoch { previous: u64, candidate: u64 },
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
}

/// Ed25519 signature emitted by a human committee signer over a `GovernanceRegistry` digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryHumanSignature {
    pub signer_id: String,
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct GovernanceRegistryHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    human_quorum_threshold: u32,
    human_signers: &'a BTreeMap<String, [u8; 32]>,
    admitted_agents: &'a BTreeMap<String, [u8; 32]>,
    trusted_rsi_pubkeys: &'a BTreeSet<String>,
}

/// Signed, epoch-versioned L4 governance trust root.
///
/// Stores human quorum Ed25519 verifying keys, admitted agent Ed25519 keys,
/// and trusted BIP-340 x-only RSI telemetry pubkeys for a `(chain_id, epoch)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceRegistry {
    pub chain_id: String,
    pub epoch: u64,
    pub human_quorum_threshold: u32,
    pub human_signers: BTreeMap<String, [u8; 32]>,
    pub admitted_agents: BTreeMap<String, [u8; 32]>,
    pub trusted_rsi_pubkeys: BTreeSet<String>,
    pub registry_hash: Digest32,
    pub human_signatures: Vec<RegistryHumanSignature>,
}

impl GovernanceRegistry {
    /// Builds and signs a genesis `GovernanceRegistry` snapshot and verifies its human quorum.
    pub fn new_signed_genesis(
        chain_id: impl Into<String>,
        epoch: u64,
        human_quorum_threshold: u32,
        human_signers: impl IntoIterator<Item = (String, VerifyingKey)>,
        admitted_agents: impl IntoIterator<Item = (String, VerifyingKey)>,
        trusted_rsi_pubkeys: impl IntoIterator<Item = String>,
        co_signers: &[(&str, &SigningKey)],
    ) -> Result<Self, RegistryError> {
        let mut registry = Self::build_unsigned(
            chain_id,
            epoch,
            human_quorum_threshold,
            human_signers,
            admitted_agents,
            trusted_rsi_pubkeys,
        )?;
        registry.sign_with(co_signers);
        registry.verify_genesis()?;
        Ok(registry)
    }

    /// Builds and signs a successor `GovernanceRegistry` snapshot authorized by `previous`'s
    /// human committee, enforcing matching `chain_id` and strictly monotonic `epoch`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_successor(
        previous: &Self,
        epoch: u64,
        human_quorum_threshold: u32,
        human_signers: impl IntoIterator<Item = (String, VerifyingKey)>,
        admitted_agents: impl IntoIterator<Item = (String, VerifyingKey)>,
        trusted_rsi_pubkeys: impl IntoIterator<Item = String>,
        previous_co_signers: &[(&str, &SigningKey)],
    ) -> Result<Self, RegistryError> {
        let mut registry = Self::build_unsigned(
            previous.chain_id.clone(),
            epoch,
            human_quorum_threshold,
            human_signers,
            admitted_agents,
            trusted_rsi_pubkeys,
        )?;
        registry.sign_with(previous_co_signers);
        registry.verify_successor(previous)?;
        Ok(registry)
    }

    fn build_unsigned(
        chain_id: impl Into<String>,
        epoch: u64,
        human_quorum_threshold: u32,
        human_signers: impl IntoIterator<Item = (String, VerifyingKey)>,
        admitted_agents: impl IntoIterator<Item = (String, VerifyingKey)>,
        trusted_rsi_pubkeys: impl IntoIterator<Item = String>,
    ) -> Result<Self, RegistryError> {
        let chain_id = chain_id.into();
        let human_map: BTreeMap<String, [u8; 32]> = human_signers
            .into_iter()
            .map(|(id, vk)| (id, vk.to_bytes()))
            .collect();
        let agent_map: BTreeMap<String, [u8; 32]> = admitted_agents
            .into_iter()
            .map(|(id, vk)| (id, vk.to_bytes()))
            .collect();
        let rsi_set: BTreeSet<String> = trusted_rsi_pubkeys.into_iter().collect();

        let registry_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            human_quorum_threshold,
            &human_map,
            &agent_map,
            &rsi_set,
        )?;

        let registry = Self {
            chain_id,
            epoch,
            human_quorum_threshold,
            human_signers: human_map,
            admitted_agents: agent_map,
            trusted_rsi_pubkeys: rsi_set,
            registry_hash,
            human_signatures: Vec::new(),
        };
        registry.validate_structure_and_hash()?;
        Ok(registry)
    }

    fn sign_with(&mut self, co_signers: &[(&str, &SigningKey)]) {
        self.human_signatures = co_signers
            .iter()
            .map(|(signer_id, signing_key)| {
                let sig = signing_key.sign(&self.registry_hash.0);
                RegistryHumanSignature {
                    signer_id: (*signer_id).to_string(),
                    signature: sig.to_bytes().to_vec(),
                }
            })
            .collect();
    }

    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        human_quorum_threshold: u32,
        human_signers: &BTreeMap<String, [u8; 32]>,
        admitted_agents: &BTreeMap<String, [u8; 32]>,
        trusted_rsi_pubkeys: &BTreeSet<String>,
    ) -> Result<Digest32, RegistryError> {
        let payload = GovernanceRegistryHashPayload {
            chain_id,
            epoch,
            human_quorum_threshold,
            human_signers,
            admitted_agents,
            trusted_rsi_pubkeys,
        };
        canonical_hash_domain(GOVERNANCE_REGISTRY_DOMAIN, &payload)
            .map_err(RegistryError::SerializationError)
    }

    /// Computes the canonical CBOR domain-separated digest of this registry snapshot.
    pub fn compute_hash(&self) -> Result<Digest32, RegistryError> {
        Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            self.human_quorum_threshold,
            &self.human_signers,
            &self.admitted_agents,
            &self.trusted_rsi_pubkeys,
        )
    }

    /// Validates all structural invariants, key encodings, and canonical CBOR hash.
    pub fn validate_structure_and_hash(&self) -> Result<(), RegistryError> {
        if self.chain_id.trim().is_empty() {
            return Err(RegistryError::EmptyChainId);
        }
        if self.human_signers.is_empty() {
            return Err(RegistryError::ZeroHumanSigners);
        }
        let threshold_usize = self.human_quorum_threshold as usize;
        if threshold_usize == 0 || threshold_usize > self.human_signers.len() {
            return Err(RegistryError::InvalidQuorumThreshold {
                threshold: self.human_quorum_threshold,
                total_signers: self.human_signers.len(),
            });
        }

        validate_unique_ed25519_map(&self.human_signers)?;
        validate_unique_ed25519_map(&self.admitted_agents)?;

        if self.trusted_rsi_pubkeys.is_empty() {
            return Err(RegistryError::EmptyTrustedRsiPubkeys);
        }
        for pk in &self.trusted_rsi_pubkeys {
            if !validate_bip340_pubkey_hex(pk) {
                return Err(RegistryError::InvalidBip340Pubkey { pubkey: pk.clone() });
            }
        }

        let expected_hash = self.compute_hash()?;
        if self.registry_hash != expected_hash {
            return Err(RegistryError::RegistryHashMismatch {
                expected: expected_hash.to_hex(),
                actual: self.registry_hash.to_hex(),
            });
        }

        Ok(())
    }

    /// Verifies `self.human_signatures` against `authorizing_signers` and `required_threshold`.
    pub fn verify_signatures_against(
        &self,
        authorizing_signers: &BTreeMap<String, [u8; 32]>,
        required_threshold: u32,
    ) -> Result<Vec<String>, RegistryError> {
        verify_ed25519_quorum_over_digest(
            &self.registry_hash,
            &self.human_signatures,
            authorizing_signers,
            required_threshold,
        )
    }

    /// Verifies a genesis (self-anchored) `GovernanceRegistry` snapshot.
    pub fn verify_genesis(&self) -> Result<Vec<String>, RegistryError> {
        self.validate_structure_and_hash()?;
        self.verify_signatures_against(&self.human_signers, self.human_quorum_threshold)
    }

    /// Verifies an epoch transition from `previous` to `self`.
    ///
    /// Enforces matching `chain_id`, strictly monotonic `self.epoch > previous.epoch`,
    /// structural validity of `self`, and valid Ed25519 human quorum signatures from
    /// `previous.human_signers` meeting `previous.human_quorum_threshold`.
    pub fn verify_successor(&self, previous: &Self) -> Result<Vec<String>, RegistryError> {
        previous.validate_structure_and_hash()?;
        if self.chain_id != previous.chain_id {
            return Err(RegistryError::ChainIdMismatch {
                expected: previous.chain_id.clone(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch <= previous.epoch {
            return Err(RegistryError::NonMonotonicEpoch {
                previous: previous.epoch,
                candidate: self.epoch,
            });
        }
        self.validate_structure_and_hash()?;
        self.verify_signatures_against(&previous.human_signers, previous.human_quorum_threshold)
    }

    /// Extracts an immutable [`VerifiedRegistryTrustAnchor`] for `arkhe-ann-spec`.
    ///
    /// Re-validates structure and canonical hash; callers must obtain the registry
    /// via `verify_genesis` or `verify_successor` before trusting it.
    pub fn to_rsi_trust_anchor(&self) -> Result<VerifiedRegistryTrustAnchor, RegistryError> {
        self.validate_structure_and_hash()?;
        if self.human_signatures.is_empty() {
            return Err(RegistryError::InsufficientHumanQuorum {
                verified: 0,
                required: self.human_quorum_threshold as usize,
            });
        }
        Ok(VerifiedRegistryTrustAnchor {
            chain_id: self.chain_id.clone(),
            epoch: self.epoch,
            registry_hash: self.registry_hash,
            trusted_rsi_pubkeys: self.trusted_rsi_pubkeys.iter().cloned().collect(),
        })
    }

    pub fn is_agent_admitted(&self, agent_id: &str) -> bool {
        self.admitted_agents.contains_key(agent_id)
    }

    pub fn admitted_agent_key(&self, agent_id: &str) -> Option<VerifyingKey> {
        self.admitted_agents
            .get(agent_id)
            .and_then(|bytes| VerifyingKey::from_bytes(bytes).ok())
    }

    pub fn admitted_agent_key_bytes(&self, agent_id: &str) -> Option<[u8; 32]> {
        self.admitted_agents.get(agent_id).copied()
    }

    pub fn human_verifying_key(&self, signer_id: &str) -> Option<VerifyingKey> {
        self.human_signers
            .get(signer_id)
            .and_then(|bytes| VerifyingKey::from_bytes(bytes).ok())
    }

    pub fn is_rsi_pubkey_trusted(&self, pubkey_hex: &str) -> bool {
        self.trusted_rsi_pubkeys.contains(pubkey_hex)
    }
}

/// Stateful registry tracker enforcing strictly monotonic epoch transitions per `chain_id`.
#[derive(Clone, Debug)]
pub struct GovernanceRegistryStore {
    active: GovernanceRegistry,
}

impl GovernanceRegistryStore {
    /// Initializes a store from a verified genesis `GovernanceRegistry` snapshot.
    pub fn from_genesis(genesis: GovernanceRegistry) -> Result<Self, RegistryError> {
        genesis.verify_genesis()?;
        Ok(Self { active: genesis })
    }

    pub fn active(&self) -> &GovernanceRegistry {
        &self.active
    }

    /// Activates a new epoch snapshot after verifying strictly monotonic epoch progression
    /// and valid human quorum signatures from the currently active committee.
    pub fn activate(
        &mut self,
        candidate: GovernanceRegistry,
    ) -> Result<&GovernanceRegistry, RegistryError> {
        candidate.verify_successor(&self.active)?;
        self.active = candidate;
        Ok(&self.active)
    }

    pub fn to_rsi_trust_anchor(&self) -> Result<VerifiedRegistryTrustAnchor, RegistryError> {
        self.active.to_rsi_trust_anchor()
    }
}

pub(crate) fn validate_unique_ed25519_map(
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<(), RegistryError> {
    let mut seen: HashMap<[u8; 32], String> = HashMap::with_capacity(keys.len());
    for (id, bytes) in keys {
        VerifyingKey::from_bytes(bytes)
            .map_err(|_| RegistryError::InvalidEd25519Key { id: id.clone() })?;
        if let Some(existing_id) = seen.insert(*bytes, id.clone()) {
            return Err(RegistryError::DuplicateEd25519Key {
                id: id.clone(),
                existing_id,
            });
        }
    }
    Ok(())
}

pub(crate) fn verify_ed25519_quorum_over_digest(
    digest: &Digest32,
    signatures: &[RegistryHumanSignature],
    authorizing_signers: &BTreeMap<String, [u8; 32]>,
    required_threshold: u32,
) -> Result<Vec<String>, RegistryError> {
    let required = required_threshold as usize;
    if required == 0 || required > authorizing_signers.len() {
        return Err(RegistryError::InvalidQuorumThreshold {
            threshold: required_threshold,
            total_signers: authorizing_signers.len(),
        });
    }

    let mut seen_signers: HashSet<&str> = HashSet::with_capacity(signatures.len());
    let mut verified_signers: Vec<String> = Vec::with_capacity(signatures.len());

    for entry in signatures {
        let key_bytes = authorizing_signers
            .get(&entry.signer_id)
            .ok_or_else(|| RegistryError::UnauthorizedHumanSigner(entry.signer_id.clone()))?;
        if !seen_signers.insert(entry.signer_id.as_str()) {
            return Err(RegistryError::DuplicateHumanSignature(
                entry.signer_id.clone(),
            ));
        }
        if entry.signature.is_empty() {
            return Err(RegistryError::UnsignedRegistry {
                signer_id: entry.signer_id.clone(),
            });
        }
        if entry.signature.len() != 64 {
            return Err(RegistryError::MalformedSignature {
                signer_id: entry.signer_id.clone(),
                expected: 64,
                actual: entry.signature.len(),
            });
        }

        let verifying_key =
            VerifyingKey::from_bytes(key_bytes).map_err(|_| RegistryError::InvalidEd25519Key {
                id: entry.signer_id.clone(),
            })?;
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&entry.signature);
        let signature = Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify_strict(&digest.0, &signature)
            .map_err(|_| RegistryError::InvalidSignature {
                signer_id: entry.signer_id.clone(),
            })?;

        verified_signers.push(entry.signer_id.clone());
    }

    if verified_signers.len() < required {
        return Err(RegistryError::InsufficientHumanQuorum {
            verified: verified_signers.len(),
            required,
        });
    }

    verified_signers.sort();
    Ok(verified_signers)
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    pub const TEST_RSI_PUBKEY_EPOCH_1: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    pub const TEST_RSI_PUBKEY_EPOCH_2: &str =
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    pub fn make_signing_keys(
        prefix: &str,
        count: usize,
        seed_offset: u64,
    ) -> Vec<(String, SigningKey)> {
        (0..count)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&(seed_offset + i as u64).to_le_bytes());
                let sk = SigningKey::from_bytes(&seed);
                (format!("{prefix}_{i}"), sk)
            })
            .collect()
    }

    pub type TestSigningKeyList = Vec<(String, SigningKey)>;
    pub type TestGenesisFixture = (GovernanceRegistry, TestSigningKeyList, TestSigningKeyList);

    pub fn make_test_genesis_registry() -> TestGenesisFixture {
        let humans = make_signing_keys("human", 3, 100);
        let agents = make_signing_keys("agent", 4, 200);
        let human_refs: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let registry = GovernanceRegistry::new_signed_genesis(
            "arkhe-test-chain",
            1,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_1.to_string()],
            &human_refs,
        )
        .expect("valid test genesis registry");
        (registry, humans, agents)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn test_genesis_registry_verify_and_tamper_rejection() {
        let (registry, humans, _) = make_test_genesis_registry();
        assert_eq!(
            registry.verify_genesis().unwrap(),
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Tampering with trusted_rsi_pubkeys breaks registry_hash
        let mut tampered = registry.clone();
        tampered
            .trusted_rsi_pubkeys
            .insert(TEST_RSI_PUBKEY_EPOCH_2.to_string());
        assert!(matches!(
            tampered.verify_genesis(),
            Err(RegistryError::RegistryHashMismatch { .. })
        ));

        // Recomputing hash without re-signing breaks Ed25519 signature
        tampered.registry_hash = tampered.compute_hash().unwrap();
        assert!(matches!(
            tampered.verify_genesis(),
            Err(RegistryError::InvalidSignature { .. })
        ));

        // Insufficient human quorum (1/2) rejected
        let mut under_quorum = registry.clone();
        under_quorum.human_signatures.truncate(1);
        assert_eq!(
            under_quorum.verify_genesis(),
            Err(RegistryError::InsufficientHumanQuorum {
                verified: 1,
                required: 2,
            })
        );

        // Duplicate signer replay rejected
        let mut dup = registry;
        dup.human_signatures[1] = dup.human_signatures[0].clone();
        assert_eq!(
            dup.verify_genesis(),
            Err(RegistryError::DuplicateHumanSignature(humans[0].0.clone()))
        );
    }

    #[test]
    fn test_epoch_rotation_enforces_monotonicity_and_previous_quorum() {
        let (genesis, humans, agents) = make_test_genesis_registry();
        let mut store = GovernanceRegistryStore::from_genesis(genesis.clone()).unwrap();

        let prev_signers: Vec<(&str, &SigningKey)> = humans[1..3]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let new_agents = make_signing_keys("agent", 5, 200);

        // Downgraded or equal epoch rejected
        let same_epoch = GovernanceRegistry::new_signed_successor(
            &genesis,
            1,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &prev_signers,
        );
        assert_eq!(
            same_epoch.unwrap_err(),
            RegistryError::NonMonotonicEpoch {
                previous: 1,
                candidate: 1,
            }
        );

        // Valid epoch 2 rotating RSI telemetry key and admitting agent_4
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &genesis,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            new_agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &prev_signers,
        )
        .unwrap();

        store.activate(epoch2.clone()).unwrap();
        assert_eq!(store.active().epoch, 2);
        assert!(store.active().is_agent_admitted("agent_4"));
        assert!(!store
            .active()
            .is_rsi_pubkey_trusted(TEST_RSI_PUBKEY_EPOCH_1));
        assert!(store
            .active()
            .is_rsi_pubkey_trusted(TEST_RSI_PUBKEY_EPOCH_2));

        // Rollback attempt to epoch 1 fails closed
        assert_eq!(
            store.activate(genesis),
            Err(RegistryError::NonMonotonicEpoch {
                previous: 2,
                candidate: 1,
            })
        );
    }

    #[test]
    fn test_dump_and_verify_signed_registry_fixtures() {
        let (genesis, humans, _) = make_test_genesis_registry();
        let co_signers: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let epoch2_agents = make_signing_keys("agent", 5, 200);
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &genesis,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            epoch2_agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &co_signers,
        )
        .unwrap();

        if std::env::var("ARKHE_WRITE_TEST_REGISTRY_FIXTURES").is_ok() {
            let fixtures_dir =
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures");
            std::fs::write(
                fixtures_dir.join("test_genesis_governance_registry.json"),
                serde_json::to_string_pretty(&genesis).unwrap() + "\n",
            )
            .unwrap();
            std::fs::write(
                fixtures_dir.join("test_epoch2_governance_registry.json"),
                serde_json::to_string_pretty(&epoch2).unwrap() + "\n",
            )
            .unwrap();
        }

        genesis.verify_genesis().unwrap();
        epoch2.verify_successor(&genesis).unwrap();
    }
}
