use crate::error::SdJwtError;
use crate::{disclosure::Disclosure, store::KeyStore};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use log::{error, info, warn};
use p256::ecdsa::{VerifyingKey, signature::Verifier};
use serde_json::{Map, Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
};

pub const MAX_RESOLUTION_DEPTH: usize = 10;

pub struct SdJwt {
    pub issuer_jwt: String,
    pub digest_map: HashMap<String, Disclosure>, // Second
    pub kb_jwt: Option<String>,
    pub disclosures: Vec<Disclosure>,
    pub claims: Value,
    resolved_cache: RefCell<Option<Value>>,
}

impl SdJwt {
    pub fn new(
        issuer_jwt: String,
        claims: Value,
        disclosures: Vec<Disclosure>,
        kb_jwt: Option<String>,
    ) -> Self {
        let mut digest_map = HashMap::new();
        for d in &disclosures {
            digest_map.insert(d.digest(), d.clone());
        }
        Self {
            issuer_jwt,
            claims,
            disclosures,
            digest_map,
            kb_jwt,
            resolved_cache: RefCell::new(None),
        }
    }

    fn get_now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn parse(raw: &str) -> Result<Self, SdJwtError> {
        let parts: Vec<&str> = raw.split('~').collect();
        if parts.is_empty() {
            return Err(SdJwtError::InvalidDisclosure);
        }

        let issuer_jwt = parts[0].to_string();

        // --- Extract claims from the JWT middle part ---
        let jwt_parts: Vec<&str> = issuer_jwt.split('.').collect();
        if jwt_parts.len() < 2 {
            return Err(SdJwtError::Security("Malformed JWT".into()));
        }
        let payload_json = URL_SAFE_NO_PAD
            .decode(jwt_parts[1])
            .map_err(|_| SdJwtError::Security("Invalid B64 in JWT".into()))?;
        let claims: Value = serde_json::from_slice(&payload_json)?;

        let mut disclosures = Vec::new();
        let mut kb_jwt = None;

        for (i, part) in parts.iter().enumerate().skip(1) {
            let part = part.trim(); // Remove any accidental whitespace
            if part.is_empty() {
                continue;
            }

            // If it's the last part and looks like a JWT (has dots), it's KB-JWT
            if i == parts.len() - 1 && part.contains('.') {
                kb_jwt = Some(part.to_string());
            } else {
                // It's a disclosure. If it's NOT a valid disclosure,
                // we should skip it or handle it gracefully instead of crashing.
                let decoded = match URL_SAFE_NO_PAD.decode(part) {
                    Ok(bytes) => bytes,
                    Err(_) => continue, // Skip parts that aren't valid Base64
                };

                let arr: Vec<Value> = match serde_json::from_slice(&decoded) {
                    Ok(a) => a,
                    Err(_) => continue, // This is where your "Expected Value" error was born
                };

                if arr.len() >= 2 {
                    disclosures.push(Disclosure::new(
                        arr[0].as_str().unwrap_or("").to_string(),
                        arr.get(1).and_then(|v| v.as_str().map(|s| s.to_string())),
                        arr.last().cloned().unwrap_or(Value::Null),
                    ));
                }
            }
        }

        Ok(Self::new(issuer_jwt, claims, disclosures, kb_jwt))
    }

    pub fn resolve(&self, claims: Value) -> Result<Value, SdJwtError> {
        // Check if we already have a cached version
        let cache = self.resolved_cache.borrow();
        if let Some(cached_val) = cache.as_ref() {
            return Ok(cached_val.clone());
        }
        // Drop the immutable borrow so we can resolve and then borrow_mut
        drop(cache);

        // If not, resolve it
        let mut seen = HashSet::new();
        let resolved = self.resolve_recursive(claims, &mut seen, 0)?;

        // Store in cache for next time
        *self.resolved_cache.borrow_mut() = Some(resolved.clone());

        Ok(resolved)
    }

    fn resolve_recursive(
        &self,
        v: Value,
        seen: &mut HashSet<String>,
        depth: usize,
    ) -> Result<Value, SdJwtError> {
        if depth > MAX_RESOLUTION_DEPTH {
            return Err(SdJwtError::MaxDepthExceeded(MAX_RESOLUTION_DEPTH));
        }

        match v {
            Value::Object(mut map) => {
                let mut resolved = Map::new();

                // Handle Object-Level Disclosures: "_sd": ["digest1", ...]
                if let Some(Value::Array(digests)) = map.remove("_sd") {
                    for d_val in digests {
                        let d_str = d_val.as_str().ok_or(SdJwtError::InvalidDisclosure)?;

                        if let Some(disc) = self.digest_map.get(d_str) {
                            if !seen.insert(d_str.to_string()) {
                                return Err(SdJwtError::DuplicateDigest(d_str.to_string()));
                            }

                            let name = disc
                                .claim_name
                                .as_ref()
                                .ok_or(SdJwtError::InvalidDisclosure)?;

                            // Collision Check
                            if resolved.contains_key(name) {
                                return Err(SdJwtError::ClaimCollision(name.clone()));
                            }

                            resolved.insert(
                                name.clone(),
                                self.resolve_recursive(disc.value.clone(), seen, depth + 1)?,
                            );
                        }
                    }
                }

                // Resolve normal keys
                for (k, val) in map {
                    if resolved.contains_key(&k) {
                        return Err(SdJwtError::ClaimCollision(k));
                    }
                    resolved.insert(k, self.resolve_recursive(val, seen, depth + 1)?);
                }

                Ok(Value::Object(resolved))
            }

            Value::Array(arr) => {
                let mut resolved_arr = Vec::new();
                for item in arr {
                    // Check for Array-Element Disclosure: {"...": "digest"}
                    if let Some(digest) = item
                        .as_object()
                        .and_then(|o| o.get("..."))
                        .and_then(|d| d.as_str())
                    {
                        if let Some(disclosure) = self.digest_map.get(digest) {
                            // Security: Double usage check
                            if !seen.insert(digest.to_string()) {
                                return Err(SdJwtError::DuplicateDigest(digest.to_string()));
                            }
                            // Unpack the hidden array element
                            resolved_arr.push(self.resolve_recursive(
                                disclosure.value.clone(),
                                seen,
                                depth + 1,
                            )?);
                        } else {
                            // Disclosure not provided, keep as redacted
                            resolved_arr.push(item);
                        }
                    } else {
                        // Regular array item (could be a nested object)
                        resolved_arr.push(self.resolve_recursive(item, seen, depth + 1)?);
                    }
                }
                Ok(Value::Array(resolved_arr))
            }

            _ => Ok(v),
        }
    }

    pub fn process_recursive(&mut self, value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut new_map = Map::new();
                let mut sd_list = Vec::new();

                for (k, v) in map {
                    if k.starts_with("sd_") {
                        // Object-level disclosure: [salt, key, value]
                        let clean_key = k.strip_prefix("sd_").unwrap_or_default().to_string();
                        let d = self.create_disclosure(Some(clean_key), v);
                        sd_list.push(json!(d.digest()));
                    } else {
                        // Regular key: recurse into the value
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
                    if let Some(inner) = v.as_object().and_then(|o| o.get("_sd_proxy")) {
                        // Array-level disclosure: [salt, value] (Note the None for key)
                        let d = self.create_disclosure(None, inner.clone());
                        new_arr.push(json!({ "...": d.digest() }));
                    } else {
                        // Regular array item: recurse
                        new_arr.push(self.process_recursive(v));
                    }
                }
                Value::Array(new_arr)
            }
            _ => value,
        }
    }

    /// Verifies that the JWT header matches the required algorithm and type.
    pub fn verify_header(
        &self,
        expected_alg: &str,
        expected_typ: Option<&str>,
    ) -> Result<(), SdJwtError> {
        let parts: Vec<&str> = self.issuer_jwt.split('.').collect();
        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| SdJwtError::Security("Invalid B64 in Header".into()))?;

        let header: Value = serde_json::from_slice(&header_bytes)?;

        // Verify Algorithm (e.g., "ES256")
        let alg = header["alg"].as_str().unwrap_or("none");
        if alg != expected_alg {
            return Err(SdJwtError::AlgorithmMismatch {
                expected: expected_alg.to_string(),
                found: alg.to_string(),
            });
        }

        // Verify Type (e.g., "vc+sd-jwt")
        if let Some(typ) = expected_typ {
            let found_typ = header["typ"].as_str().unwrap_or("");
            if found_typ != typ {
                return Err(SdJwtError::Security(format!(
                    "Invalid typ: expected {}, got {}",
                    typ, found_typ
                )));
            }
        }

        Ok(())
    }

    /// Internal helper to generate salts and track disclosures.
    fn create_disclosure(&mut self, key: Option<String>, value: Value) -> Disclosure {
        let mut salt = [0u8; 16];
        rand::fill(&mut salt);
        let d = Disclosure::new(URL_SAFE_NO_PAD.encode(salt), key, value);
        self.disclosures.push(d.clone());
        d
    }

    /// Verifies the Issuer's signature using a symmetric key (HS256)
    pub fn verify_signature_symmetric(&self, key: &[u8]) -> Result<(), SdJwtError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        let parts: Vec<&str> = self.issuer_jwt.split('.').collect();
        if parts.len() != 3 {
            return Err(SdJwtError::Security("Invalid JWS format".into()));
        }

        let message = format!("{}.{}", parts[0], parts[1]);
        let signature = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| SdJwtError::Security("Invalid signature encoding".into()))?;

        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| SdJwtError::Crypto("Invalid key length".into()))?;
        mac.update(message.as_bytes());

        mac.verify_slice(&signature)
            .map_err(|_| SdJwtError::Security("Signature mismatch".into()))
    }

    pub fn verify_kb(
        &self,
        pub_key: &VerifyingKey,
        aud: &str,
        nonce: &str,
    ) -> Result<(), SdJwtError> {
        info!("Starting Key Binding verification for audience: {}", aud);

        let kb = self.kb_jwt.as_ref().ok_or_else(|| {
            error!("Verification failed: No KB-JWT provided in presentation");
            SdJwtError::Security("No KB-JWT found".into())
        })?;

        let parts: Vec<&str> = kb.split('.').collect();
        if parts.len() != 3 {
            return Err(SdJwtError::Security("Invalid KB-JWT format".into()));
        }

        // Check KB-JWT Header BEFORE verifying signature
        let kb_header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| SdJwtError::InvalidDisclosure)?;
        let kb_header: Value = serde_json::from_slice(&kb_header_bytes)?;

        if kb_header["alg"] != "ES256" {
            return Err(SdJwtError::Security("KB-JWT must use ES256".into()));
        }

        // Verify the Signature (Already implemented)
        let msg = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| SdJwtError::InvalidDisclosure)?;
        let signature = p256::ecdsa::Signature::from_der(&sig_bytes)
            .map_err(|e| SdJwtError::Crypto(e.to_string()))?;

        if let Err(e) = pub_key.verify(msg.as_bytes(), &signature) {
            error!(
                "Cryptographic failure: KB-JWT signature mismatch for aud={} | error: {}",
                aud, e
            );
            return Err(SdJwtError::Security("KB-JWT Signature invalid".into()));
        }

        // Parse Payload to check claims
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| SdJwtError::InvalidDisclosure)?;
        let payload: Value = serde_json::from_slice(&payload_bytes)?;

        let now = self.get_now_unix();

        // Check Expiration (exp)
        let leeway = 60; // seconds
        if let Some(exp) = payload["exp"].as_u64() {
            if now > (exp + leeway) {
                warn!(
                    "Access denied: Token expired at {} (current time: {})",
                    exp, now
                );
                return Err(SdJwtError::TokenExpired("KB-JWT has expired".into()));
            }
        }

        // Check "Not Before" (nbf)
        if let Some(nbf) = payload["nbf"].as_u64() {
            if now < nbf {
                return Err(SdJwtError::TokenExpired("KB-JWT is not yet valid".into()));
            }
        }

        // Prevent "Clock Skew" or "Eternal Tokens" (iat)
        // Even if 'exp' isn't set, we might want to reject tokens older than 5 minutes
        if let Some(iat) = payload["iat"].as_u64() {
            if now > (iat + 300 + leeway) {
                // 5-minute window for the challenge/response
                return Err(SdJwtError::TokenExpired("KB-JWT is too old (stale)".into()));
            }
        }

        // Check Audience and Nonce
        if payload["aud"] != aud || payload["nonce"] != nonce {
            return Err(SdJwtError::Security("KB-JWT aud/nonce mismatch".into()));
        }

        // Verify sd_hash
        // We recalculate the hash of the disclosures we actually parsed
        let calculated_hash = Self::calculate_sd_hash(&self.disclosures);

        if let Some(provided_hash) = payload["sd_hash"].as_str() {
            if provided_hash != calculated_hash {
                error!("Critical: sd_hash mismatch! Potential replay or tampering detected.");
                return Err(SdJwtError::Security(
                    "sd_hash mismatch: Presentation has been tampered with".into(),
                ));
            }
        } else {
            return Err(SdJwtError::Security("Missing sd_hash in KB-JWT".into()));
        }

        info!("Key Binding successfully verified for device identity.");
        Ok(())
    }

    // Ensure this helper is available in the impl SdJwt block
    pub fn calculate_sd_hash(disclosures: &[Disclosure]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();

        // Spec: Concatenate all encoded disclosures with tildes
        let mut combined = String::new();
        for (i, d) in disclosures.iter().enumerate() {
            combined.push_str(&d.encode());
            if i < disclosures.len() - 1 {
                combined.push('~');
            }
        }

        hasher.update(combined.as_bytes());
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    }

    pub fn verify_kb_with_provider<F>(
        &self,
        get_key: F, // A closure that returns a key based on a Key ID
        aud: &str,
        nonce: &str,
    ) -> Result<(), SdJwtError>
    where
        F: Fn(&str) -> Option<VerifyingKey>,
    {
        let header = self.get_kb_header()?;
        let kid = header["kid"]
            .as_str()
            .ok_or(SdJwtError::Security("Missing Key ID".into()))?;

        let pub_key = get_key(kid).ok_or(SdJwtError::Security("Unknown or revoked key".into()))?;

        self.verify_kb(&pub_key, aud, nonce)
    }

    /// Helper to extract and parse the KB-JWT header
    pub fn get_kb_header(&self) -> Result<Value, SdJwtError> {
        let kb = self
            .kb_jwt
            .as_ref()
            .ok_or(SdJwtError::Security("No KB-JWT found".into()))?;

        let parts: Vec<&str> = kb.split('.').collect();
        if parts.is_empty() {
            return Err(SdJwtError::Security("Invalid KB-JWT format".into()));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| SdJwtError::Security("Invalid B64 in KB-JWT Header".into()))?;

        let header: Value = serde_json::from_slice(&header_bytes)?;
        Ok(header)
    }

    /// Rotational Verification: Automatically finds the right key in the store
    pub fn verify_kb_automatic(
        &self,
        keystore: &KeyStore,
        aud: &str,
        nonce: &str,
    ) -> Result<(), SdJwtError> {
        // Peek at the header to see which key the device is using
        let header = self.get_kb_header()?;

        let kid = header["kid"]
            .as_str()
            .ok_or_else(|| SdJwtError::Security("KB-JWT missing 'kid' in header".into()))?;

        // Lookup the key in our store
        let pub_key = keystore
            .get_key(kid)
            .ok_or_else(|| SdJwtError::Security(format!("Unknown or revoked Key ID: {}", kid)))?;

        // Perform the actual cryptographic and temporal check
        self.verify_kb(pub_key, aud, nonce)
    }
}
