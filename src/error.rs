use thiserror::Error;

#[derive(Error, Debug)]
pub enum SdJwtError {
    #[error("Maximum disclosure recursion depth exceeded ({0})")]
    MaxDepthExceeded(usize),
    #[error("Disclosure digest used more than once: {0}")]
    DuplicateDigest(String),
    #[error("Claim collision: {0} already present")]
    ClaimCollision(String),
    #[error("Invalid disclosure format")]
    InvalidDisclosure,
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Security error: {0}")]
    Security(String),
    // New variants to replace anyhow
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Key format error: {0}")]
    Key(String),
    #[error("Key Binding error: sd_hash mismatch")]
    SdHashMismatch,
    #[error("Token timing error: {0}")]
    TokenExpired(String),
    #[error("Algorithm mismatch: expected {expected}, got {found}")]
    AlgorithmMismatch { expected: String, found: String },
}
