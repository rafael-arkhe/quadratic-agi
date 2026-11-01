use arkhe_crypto::MlDsa65KeyPair;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

/// Abstract hardware keystore integration modeling Android StrongBox + TEE
pub struct StrongBoxKeyStore {
    strongbox_pqc: MlDsa65KeyPair,
    tee_software_ed25519: SigningKey,
}

impl StrongBoxKeyStore {
    pub fn init_keystore() -> Self {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        Self {
            strongbox_pqc: pqc,
            tee_software_ed25519: ed,
        }
    }

    pub fn strongbox_pqc(&self) -> &MlDsa65KeyPair {
        &self.strongbox_pqc
    }

    pub fn tee_ed25519(&self) -> &SigningKey {
        &self.tee_software_ed25519
    }
}

impl Default for StrongBoxKeyStore {
    fn default() -> Self {
        Self::init_keystore()
    }
}
