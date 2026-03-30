pub mod builder;
pub mod disclosure;
pub mod error;
pub mod pem;
pub mod sdjwt;
pub mod store;

pub use builder::SdJwtBuilder;
pub use disclosure::Disclosure;
pub use error::SdJwtError;
pub use sdjwt::SdJwt;

#[cfg(test)]
mod tests {
    use crate::store::KeyStore;

    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    #[test]
    fn test_sdjwt_recursive_resolution() {
        // Create a builder and add a top-level claim
        let builder = SdJwtBuilder::new().add_sd_claim("salary", json!(50000));

        // Create a disclosure for "street"
        let street_disc = Disclosure::new("s1".into(), Some("street".into()), json!("123 Main St"));

        // Create "address" which contains the "street" disclosure
        let addr_value = json!({
            "city": "Nuremberg",
            "_sd": [street_disc.digest()]
        });

        // Wrap "address" in its own disclosure
        let addr_disc = Disclosure::new("s2".into(), Some("address".into()), addr_value);

        // Collect all disclosures
        let mut disclosures = builder.disclosures.clone();
        disclosures.push(street_disc);
        disclosures.push(addr_disc.clone());

        // Define the claims structure (the JWT payload)
        let claims = json!({
            "user": {
                "id": "12345",
                "_sd": [addr_disc.digest()]
            },
            "_sd": [builder.disclosures[0].digest()]
        });

        // Initialize SdJwt with the CLAIMS argument included
        // We pass 'claims.clone()' as the second argument
        let sdjwt = SdJwt::new("mock_token".into(), claims.clone(), disclosures, None);

        // Use the internal claims for resolution
        let resolved = sdjwt
            .resolve(sdjwt.claims.clone())
            .expect("Resolution failed");

        // Assertions
        assert_eq!(resolved["user"]["address"]["street"], "123 Main St");
        assert_eq!(resolved["user"]["address"]["city"], "Nuremberg");
        assert_eq!(resolved["salary"], 50000);
        assert_eq!(resolved["user"]["id"], "12345");
    }

    #[test]
    fn test_sdjwt_security_double_usage() {
        let d = Disclosure::new("salt".into(), Some("foo".into()), json!("bar"));
        let digest = d.digest();

        let claims = json!({ "_sd": [digest.clone(), digest.clone()] });

        // Pass the claims to the constructor
        let sdjwt = SdJwt::new("mock".into(), claims.clone(), vec![d], None);
        let err = sdjwt.resolve(sdjwt.claims.clone()).unwrap_err();

        assert!(err.to_string().contains("used more than once"));
    }

    #[test]
    fn test_sdjwt_security_max_depth() {
        let mut claims = json!({"bottom": "value"});
        let mut disclosures = Vec::new();

        for i in 0..15 {
            let d = Disclosure::new(format!("s{}", i), Some("nested".into()), claims);
            let digest = d.digest();
            claims = json!({ "_sd": [digest] });
            disclosures.push(d);
        }

        // Pass the claims to the constructor
        let sdjwt = SdJwt::new("mock".into(), claims.clone(), disclosures, None);
        let err = sdjwt.resolve(sdjwt.claims.clone()).unwrap_err();

        assert!(err.to_string().contains("recursion depth exceeded"));
    }

    #[test]
    fn test_algorithm_downgrade_protection() {
        // Create an SD-JWT that claims to be "none" algorithm
        let builder = SdJwtBuilder::new().add_sd_claim("sensor", json!("active"));
        let sdjwt = builder.build("eyJhbGciOiJub25lIn0.eyJlcnJvciI6InRydWUifQ.".into());

        // This should fail because we expect ES256
        let result = sdjwt.verify_header("ES256", None);
        assert!(result.is_err(), "Should have rejected 'none' algorithm");
    }

    #[test]
    fn test_expired_kb_jwt() {
        use p256::ecdsa::{SigningKey, signature::Signer};

        // Generate a real key pair for the test
        let raw_secret = [1u8; 32]; // Fixed seed for consistency
        let signing_key = SigningKey::from_slice(&raw_secret)
            .unwrap_or_else(|_| panic!("Failed to create signing key"));
        let verifying_key = p256::ecdsa::VerifyingKey::from(&signing_key);

        let old_time = 1000000u64;

        // Prepare the Payload
        let header_json = json!({"alg":"ES256","typ":"kb+jwt"});
        let payload_json = json!({
            "iat": old_time,
            "exp": old_time + 10, // Expired
            "aud": "controller",
            "nonce": "123",
            "sd_hash": SdJwt::calculate_sd_hash(&[]) // Empty hash for empty disclosures
        });

        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.to_string());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.to_string());
        let signing_input = format!("{}.{}", header_b64, payload_b64);

        // Sign the input for real
        let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der());

        let mock_kb = format!("{}.{}", signing_input, sig_b64);

        // Setup SdJwt
        let sdjwt = SdJwt::new(
            "header.payload.sig".into(),
            json!({}),
            vec![],
            Some(mock_kb),
        );

        // Run verification against the matching public key
        let res = sdjwt.verify_kb(&verifying_key, "controller", "123");

        match res {
            // This is what we want!
            Err(SdJwtError::TokenExpired(_)) => {
                println!("Success: Caught expiration after valid signature check")
            }
            Err(e) => panic!("Should have hit Expiration, but hit: {:?}", e),
            Ok(_) => panic!("Security flaw: Expired token was accepted!"),
        }
    }

    #[test]
    fn test_key_rotation_automatic_lookup() {
        use p256::ecdsa::{SigningKey, signature::Signer};
        use std::time::{SystemTime, UNIX_EPOCH};

        // Get the actual current time for the test
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut store = KeyStore::new();
        let key2 = dummy_pub_key_with_seed(2);
        store.add_key("moxa-nuremberg-v2".into(), key2);

        let raw_seed2 = [2u8; 32];
        let signing_key2 = SigningKey::from_slice(&raw_seed2)
            .unwrap_or_else(|_| panic!("Failed to create signing key"));

        let header_json = json!({
            "alg": "ES256",
            "typ": "kb+jwt",
            "kid": "moxa-nuremberg-v2"
        });

        // Use the 'now' timestamp so it passes the 5-minute stale check
        let payload_json = json!({
            "iat": now,
            "exp": now + 3600, // Valid for 1 hour
            "aud": "controller",
            "nonce": "secure_nonce",
            "sd_hash": SdJwt::calculate_sd_hash(&[])
        });

        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.to_string());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.to_string());
        let signing_input = format!("{}.{}", header_b64, payload_b64);

        let signature: p256::ecdsa::Signature = signing_key2.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der());
        let mock_kb = format!("{}.{}", signing_input, sig_b64);

        let sdjwt = SdJwt::new("issuer.jwt.sig".into(), json!({}), vec![], Some(mock_kb));

        // This should now return Ok(())
        let result = sdjwt.verify_kb_automatic(&store, "controller", "secure_nonce");

        assert!(result.is_ok(), "Verification failed: {:?}", result.err());
    }
}

#[cfg(test)]
fn dummy_pub_key_with_seed(seed: u8) -> p256::ecdsa::VerifyingKey {
    use p256::ecdsa::SigningKey;
    // Create a deterministic 32-byte seed (e.g., [1,1,1...], [2,2,2...])
    let mut raw_seed = [0u8; 32];
    for i in 0..32 {
        raw_seed[i] = seed;
    }
    let signing_key = SigningKey::from_slice(&raw_seed).expect("32 bytes is valid");
    p256::ecdsa::VerifyingKey::from(&signing_key)
}
