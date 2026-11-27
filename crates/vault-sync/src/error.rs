//! Error types for vault sync and merging operations.

use thiserror::Error;

/// Errors that can occur during vault synchronization or document merging.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Standard I/O error during network transmission or file handling.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Error serializing data.
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Error deserializing data.
    #[error("Deserialization error: {0}")]
    Deserialization(String),

    /// Cryptographic handshake, decryption, or authentication error.
    #[error("Cryptographic error: {0}")]
    Crypto(String),

    /// Invalid sync pairing ticket or address format.
    #[error("Invalid sync ticket: {0}")]
    InvalidTicket(String),

    /// Peer authentication or SAS verification failed.
    #[error("Peer authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Peer sent unexpected or malformed protocol frame.
    #[error("Protocol error: {0}")]
    Protocol(String),

    /// Vault core domain error.
    #[error("Vault core error: {0}")]
    Core(#[from] vault_core::error::CoreError),
}
