//! Error types for vault core operations.

use thiserror::Error;
use vault_crypto::CryptoError;
use vault_format::FormatError;

/// High-level errors originating from vault document operations, TOTP, and generators.
#[derive(Debug, Error)]
pub enum CoreError {
    /// CBOR or JSON serialization error.
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// CBOR or JSON deserialization error.
    #[error("Deserialization error: {0}")]
    Deserialization(String),

    /// Requested item was not found.
    #[error("Item not found: {0}")]
    ItemNotFound(String),

    /// Folder not found.
    #[error("Folder not found: {0}")]
    FolderNotFound(String),

    /// TOTP generation or parsing error.
    #[error("TOTP error: {0}")]
    Totp(String),

    /// Shamir's Secret Sharing error.
    #[error("Shamir SSS recovery error: {0}")]
    Shamir(String),

    /// Cryptographic generator error.
    #[error("Generator error: {0}")]
    Generator(String),

    /// Validation or security constraint violation.
    #[error("Validation error: {0}")]
    Validation(String),

    /// Browser pairing or session framing error.
    #[error("Pairing error: {0}")]
    Pairing(String),

    /// Import error.
    #[error("Import error: {0}")]
    Import(String),

    /// Underlying cryptographic error.
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Container format error.
    #[error("Format error: {0}")]
    Format(#[from] FormatError),
}
