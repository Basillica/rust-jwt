use crate::disclosure::Disclosure;
use crate::sdjwt::SdJwt;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

pub struct SdJwtBuilder {
    pub disclosures: Vec<Disclosure>,
    claims: Map<String, Value>,
}

impl SdJwtBuilder {
    pub fn new() -> Self {
        Self {
            disclosures: Vec::new(),
            claims: Map::new(),
        }
    }

    pub fn add_sd_claim(mut self, key: &str, value: Value) -> Self {
        let d = self.create_disclosure(Some(key.to_string()), value);

        self.claims
            .entry("_sd".to_string())
            .or_insert(Value::Array(vec![]))
            .as_array_mut()
            .unwrap_or_else(|| panic!("Expected Array"))
            .push(json!(d.digest()));

        self.disclosures.push(d);
        self
    }

    /// Recursively processes a JSON value to find SD() markers (simulated here by checking for specific structures or manual flagging)
    pub fn process_recursive(&mut self, value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut new_map = Map::new();
                let mut sd_list = Vec::new();

                for (k, v) in map {
                    // If key starts with SD_MARKER (e.g., "sd_"), make it a disclosure
                    if k.starts_with("sd_") {
                        let clean_key = k.strip_prefix("sd_").unwrap_or_default().to_string();
                        let d = self.create_disclosure(Some(clean_key), v);
                        sd_list.push(json!(d.digest()));
                    } else {
                        new_map.insert(k, self.process_recursive(v));
                    }
                }

                if !sd_list.is_empty() {
                    new_map.insert("_sd".to_string(), Value::Array(sd_list));
                }
                Value::Object(new_map)
            }
            Value::Array(arr) => {
                let mut new_arr = Vec::new();
                for v in arr {
                    // Check if the array element is marked for disclosure
                    // Example trigger: {"_sd_proxy": "actual_value"}
                    if let Some(inner) = v.as_object().and_then(|o| o.get("_sd_proxy")) {
                        let d = self.create_disclosure(None, inner.clone());
                        new_arr.push(json!({ "...": d.digest() }));
                    } else {
                        new_arr.push(self.process_recursive(v));
                    }
                }
                Value::Array(new_arr)
            }
            _ => value,
        }
    }

    fn create_disclosure(&mut self, key: Option<String>, value: Value) -> Disclosure {
        let mut salt = [0u8; 16];
        rand::fill(&mut salt);
        let d = Disclosure::new(URL_SAFE_NO_PAD.encode(salt), key, value);
        self.disclosures.push(d.clone());
        d
    }

    pub fn build(self, issuer_jwt: String) -> SdJwt {
        SdJwt::new(
            issuer_jwt,
            serde_json::Value::Object(self.claims),
            self.disclosures,
            None,
        )
    }
}
