use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Disclosure {
    pub salt: String,
    pub claim_name: Option<String>,
    pub value: Value,
}

impl Disclosure {
    pub fn new(salt: String, name: Option<String>, value: Value) -> Self {
        Self {
            salt,
            claim_name: name,
            value,
        }
    }

    pub fn encode(&self) -> String {
        let mut arr = vec![json!(self.salt)];
        if let Some(name) = &self.claim_name {
            arr.push(json!(name));
        }
        arr.push(self.value.clone());
        let json_bytes = serde_json::to_vec(&arr).unwrap_or_default();
        URL_SAFE_NO_PAD.encode(json_bytes)
    }

    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.encode().as_bytes());
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    }
}
