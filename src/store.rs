use p256::ecdsa::VerifyingKey;
use std::collections::HashMap;

pub struct KeyStore {
    keys: HashMap<String, VerifyingKey>,
}

impl KeyStore {
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub fn add_key(&mut self, kid: String, key: VerifyingKey) {
        self.keys.insert(kid, key);
    }

    pub fn get_key(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.get(kid)
    }
}
