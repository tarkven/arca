//! Error types for cryptographic operations in ARCA.

use thiserror::Error;

/// Cryptographic error variants for `vault-crypto`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD authentication or integrity check failed (data was tampered with or key is wrong).
    #[error("AEAD integrity verification failed")]
    AeadVerificationFailed,

    /// KDF parameter validation failed.
    #[error("Invalid KDF parameters: {0}")]
    InvalidKdfParams(String),

    /// Argon2 internal processing error.
    #[error("Argon2 derivation error: {0}")]
    KdfInternalError(String),

    /// Buffer length mismatch.
    #[error("Invalid length: expected {expected}, found {actual}")]
    LengthMismatch {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
}
