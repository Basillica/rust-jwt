use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Signer;
use rust_jwt::Disclosure;
use rust_jwt::builder::SdJwtBuilder;
use rust_jwt::error::SdJwtError;
use rust_jwt::pem::{load_private_key, load_public_key};
use rust_jwt::sdjwt::SdJwt;
use serde_json::json;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn get_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn main() -> Result<(), SdJwtError> {
    println!("--- Stage 1: Basic HMAC (Symmetric) Example ---");
    run_basic_hmac_example()?;

    println!("\n--- Stage 2: Multi-Tenant Resolver Example ---");
    run_multi_tenant_example()?;

    println!("\n--- Stage 3: Asymmetric ES256 & Disk Loading ---");
    run_production_asymmetric_example0()?;

    println!("\n--- Stage 4: Asymmetric ES256 & Disk Loading V2 ---");
    run_production_asymmetric_example()?;

    println!("\n--- Stage 5: Asymmetric ES256 & Disk Loading V3 ---");
    run_production_asymmetric_example1()?;

    Ok(())
}

/// Simple example using symmetric keys (equivalent to HS256)
fn run_basic_hmac_example() -> Result<(), SdJwtError> {
    // ISSUER: Create the SD-JWT
    // Mocking a signed JWT header.payload.sig
    let mock_issuer_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkZXZpY2VfaWQiOiJtb3hhLWdhdGUtMDAxIiwibG9jYXRpb24iOiJOdXJlYW1iZXJnLUZhY3RvcnktRmxvb3ItMSJ9.sig";

    let builder = SdJwtBuilder::new()
        .add_sd_claim("device_id", json!("moxa-gate-001"))
        .add_sd_claim("location", json!("Nuremberg-Factory-Floor-1"));

    let full_sdjwt = builder.build(mock_issuer_jwt.to_string());

    // HOLDER: Prepare a presentation (Selectively disclose 'location')
    let selected_disclosure = &full_sdjwt.disclosures[1];
    let mock_kb_jwt = "kb_header.kb_payload.kb_sig";

    let presentation = format!(
        "{}~{}~{}",
        full_sdjwt.issuer_jwt,
        selected_disclosure.encode(),
        mock_kb_jwt
    );

    // VERIFIER: Parse and Resolve
    let parsed = SdJwt::parse(&presentation)?;

    let resolved = parsed.resolve(parsed.claims.clone())?;
    println!("Resolved Claims: {}", resolved);

    Ok(())
}

/// Demonstrates resolving keys based on the 'iss' field for different companies
fn run_multi_tenant_example() -> Result<(), SdJwtError> {
    let mut key_store = HashMap::new();
    key_store.insert("company-a", "secret-key-32-characters-long-123");

    // Setup the disclosure for the factory floor location
    let d = Disclosure::new(
        "salt123".into(),
        Some("location".into()),
        json!("Nuremberg-Factory-Floor-1"),
    );

    // Prepare the JWT components
    // We include the 'iss' so we can look up the correct key in the store
    let payload_json = json!({
        "iss": "company-a",
        "device_id": "moxa-001",
        "_sd": [d.digest()]
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(json!({"alg":"HS256"}).to_string().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.to_string().as_bytes());

    // Create signature using the company-a key
    let key_a = key_store.get("company-a").unwrap();
    let message = format!("{}.{}", header_b64, payload_b64);

    // Manual HMAC generation for the mock token
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key_a.as_bytes())
        .map_err(|_| SdJwtError::Crypto("Invalid key length".into()))?;
    mac.update(message.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    let mock_jwt = format!("{}.{}.{}", header_b64, payload_b64, sig_b64);

    // Construct the Full Presentation
    // Format: JWT ~ Disclosure ~ KB_JWT (with dots to satisfy the parser)
    let incoming_presentation = format!("{}~{}~fake.kb.jwt", mock_jwt, d.encode());

    // PARSE & VERIFY
    let parsed = SdJwt::parse(&incoming_presentation)?;

    // Identify the tenant from the parsed (but unverified) claims
    let issuer_id = parsed.claims["iss"]
        .as_str()
        .ok_or_else(|| SdJwtError::Security("Missing 'iss' claim in token".into()))?;

    if let Some(key) = key_store.get(issuer_id) {
        println!(
            "Key found for tenant: {}. Verifying signature...",
            issuer_id
        );

        parsed.verify_signature_symmetric(key.as_bytes())?;

        // RESOLVE
        // Now that the signature is valid, we resolve the hidden location
        let resolved_claims = parsed.resolve(parsed.claims.clone())?;

        println!("--- Verification Successful ---");
        println!(
            "Access Granted for Device: {}",
            resolved_claims["device_id"]
        );
        println!("Verified Location: {}", resolved_claims["location"]);
    } else {
        return Err(SdJwtError::Security(format!(
            "No registered key for issuer: {}",
            issuer_id
        )));
    }

    Ok(())
}

/// Full Asymmetric flow using P-256 PEM files
fn run_production_asymmetric_example0() -> Result<(), SdJwtError> {
    let device_key_path = "p384_priv.pem";
    let controller_pub_path = "p384_pub.pem";

    // Stage 0: Load Keys from Disk
    let device_priv = match load_private_key(device_key_path) {
        Ok(k) => k,
        Err(_) => {
            println!("Skipping disk load demo: PEM files not found.");
            return Ok(());
        }
    };
    let controller_pub = load_public_key(controller_pub_path)?;

    // HOLDER: Prepare Selective Disclosure
    let d = Disclosure::new(
        "salt_asym".into(),
        Some("firmware_version".into()),
        json!("v2.4.1-moxa"),
    );
    let disclosures = vec![d];

    // HOLDER: Calculate the REAL sd_hash
    let sd_hash = SdJwt::calculate_sd_hash(&disclosures);

    // HOLDER: Create KB-JWT (Key Binding)
    let nonce = "challenge-123";
    let aud = "central-controller";

    let now = get_now_unix();
    let kb_payload = json!({
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sd_hash
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","typ":"kb+jwt"}).to_string());
    let payload_b64 = URL_SAFE_NO_PAD.encode(kb_payload.to_string());
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Sign with P-256
    let signature: p256::ecdsa::Signature = device_priv.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der());
    let kb_jwt = format!("{}.{}", signing_input, sig_b64);

    // VERIFIER: Full validation
    // Mocking the issuer part: {"_sd": [digest_of_d]}
    let issuer_payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "moxa-factory-controller",
            "_sd": [disclosures[0].digest()]
        })
        .to_string(),
    );
    let mock_issuer_jwt = format!("header.{}.sig", issuer_payload);

    // Presentation format: IssuerJWT ~ Disclosure1 ~ ... ~ KB-JWT
    let presentation = format!("{}~{}~{}", mock_issuer_jwt, disclosures[0].encode(), kb_jwt);
    let parsed_presentation = SdJwt::parse(&presentation)?;

    // VERIFIER: Verify KB-JWT
    // This checks the signature, audience, nonce, AND we should verify sd_hash matches
    parsed_presentation.verify_kb(&controller_pub, aud, nonce)?;

    println!("Verification Successful: sd_hash verified: {}", sd_hash);

    Ok(())
}

fn run_production_asymmetric_example() -> Result<(), SdJwtError> {
    // Stage 0: Path Debugging
    let device_key_path = "p384_priv.pem";
    let controller_pub_path = "p384_pub.pem";

    // Load Keys
    let device_priv = match load_private_key(device_key_path) {
        Ok(k) => k,
        Err(e) => {
            println!("Failed to load {}: {}", device_key_path, e);
            println!("Skipping disk load demo.");
            return Ok(());
        }
    };

    let controller_pub = match load_public_key(controller_pub_path) {
        Ok(k) => k,
        Err(e) => {
            println!("Failed to load {}: {}", controller_pub_path, e);
            return Err(e);
        }
    };

    // HOLDER: Prepare Selective Disclosure
    // We are only revealing the 'firmware' for this device
    let d = Disclosure::new(
        "salt_asym_123".into(),
        Some("firmware".into()),
        json!("v3.1.0-industrial"),
    );
    let presented_disclosures = vec![d.clone()];

    // HOLDER: Calculate the REAL sd_hash
    // This creates a fingerprint of the disclosures to "bind" them to the signature
    let sd_hash = SdJwt::calculate_sd_hash(&presented_disclosures);

    // HOLDER: Create KB-JWT (Key Binding)
    let nonce = "moxa-challenge-999";
    let aud = "central-controller";

    let now = get_now_unix();
    let kb_payload = json!({
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sd_hash
    });

    let header_b64 =
        URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","typ":"kb+jwt"}).to_string().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(kb_payload.to_string().as_bytes());
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // SIGN with the Device Private Key
    let signature: p256::ecdsa::Signature = device_priv.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der());
    let kb_jwt = format!("{}.{}", signing_input, sig_b64);

    // VERIFIER: Parse the full presentation
    // Mocking the Issuer JWT that contains the digest for our disclosure
    let issuer_payload = json!({
        "iss": "moxa-cloud",
        "sub": "gateway-001",
        "_sd": [d.digest()]
    });
    let i_pay_b64 = URL_SAFE_NO_PAD.encode(issuer_payload.to_string().as_bytes());
    let mock_issuer_jwt = format!("eyJhbGciOiJFUzI1NiJ9.{}.sig", i_pay_b64);

    // Presentation: JWT ~ Disclosure ~ KB-JWT
    let presentation = format!("{}~{}~{}", mock_issuer_jwt, d.encode(), kb_jwt);
    let parsed_presentation = SdJwt::parse(&presentation)?;

    // VERIFIER: Validate Key Binding
    // This verifies: Signature is from the device, Aud/Nonce match, Token is not expired
    parsed_presentation.verify_kb(&controller_pub, aud, nonce)?;

    println!("--- Stage 4 Successful ---");
    println!("Device Identity: Verified via ES256");
    println!("SD Hash Match: {}", sd_hash);

    Ok(())
}

fn run_production_asymmetric_example1() -> Result<(), SdJwtError> {
    let device_key_path = "p384_priv.pem";
    let controller_pub_path = "p384_pub.pem";

    let device_priv = match load_private_key(device_key_path) {
        Ok(k) => k,
        Err(e) => {
            println!("Failed to load {}: {}", device_key_path, e);
            return Ok(());
        }
    };
    let controller_pub = load_public_key(controller_pub_path)?;

    // HOLDER: Create the Disclosure
    let d = Disclosure::new(
        "salt_industrial_001".into(),
        Some("firmware_version".into()),
        json!("v4.2.1-moxa-stable"),
    );
    let presented_disclosures = vec![d.clone()];

    // HOLDER: Calculate the REAL sd_hash
    // We must hash the encoded disclosure to bind it to the KB-JWT signature
    let sd_hash = SdJwt::calculate_sd_hash(&presented_disclosures);
    println!("Generated SD Hash for Binding: {}", sd_hash);

    // HOLDER: Create KB-JWT (Key Binding)
    let nonce = "moxa-challenge-555";
    let aud = "central-controller";

    let now = get_now_unix();
    let kb_payload = json!({
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sd_hash
    });

    let header_b64 =
        URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","typ":"kb+jwt"}).to_string().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(kb_payload.to_string().as_bytes());
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // Sign with P-256
    let signature: p256::ecdsa::Signature = device_priv.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der());
    let kb_jwt = format!("{}.{}", signing_input, sig_b64);

    // VERIFIER: Parse the full presentation
    // Mock the original Issuer JWT that contains the digest
    let issuer_payload = json!({
        "iss": "moxa-hq",
        "_sd": [d.digest()]
    });
    let i_pay_b64 = URL_SAFE_NO_PAD.encode(issuer_payload.to_string().as_bytes());
    let mock_issuer_jwt = format!("eyJhbGciOiJFUzI1NiJ9.{}.sig", i_pay_b64);

    // Final string: JWT ~ Disclosure ~ KB-JWT
    let presentation = format!("{}~{}~{}", mock_issuer_jwt, d.encode(), kb_jwt);
    let parsed_presentation = SdJwt::parse(&presentation)?;

    // VERIFIER: Validate Key Binding
    parsed_presentation.verify_kb(&controller_pub, aud, nonce)?;

    println!("--- Stage 5 Successful ---");
    println!("Verified Device Identity (ES256) and Cryptographic Binding.");

    Ok(())
}
