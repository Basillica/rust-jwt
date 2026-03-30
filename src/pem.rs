use crate::error::SdJwtError;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use std::fs;
use std::path::Path;

pub fn load_private_key<P: AsRef<Path>>(path: P) -> Result<SigningKey, SdJwtError> {
    let pem = fs::read_to_string(path)?; // Automatically converts to SdJwtError::Io
    SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| SdJwtError::Key(format!("Invalid Private Key PEM: {}", e)))
}

pub fn load_public_key<P: AsRef<Path>>(path: P) -> Result<VerifyingKey, SdJwtError> {
    let pem = fs::read_to_string(path)?; // Automatically converts to SdJwtError::Io
    VerifyingKey::from_public_key_pem(&pem)
        .map_err(|e| SdJwtError::Key(format!("Invalid Public Key PEM: {}", e)))
}
