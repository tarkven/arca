//! Format and persistence error types for ARCA.

use thiserror::Error;
use vault_crypto::CryptoError;

/// Errors arising during container parsing, serialization, or atomic disk I/O.
#[derive(Debug, Error)]
pub enum FormatError {
    /// Invalid magic bytes found in file header.
    #[error("Invalid container magic bytes: not an ARCA vault")]
    InvalidMagic,

    /// Container version is not supported by this build.
    #[error("Unsupported vault format version: {0}")]
    UnsupportedVersion(u16),

    /// Underlying cryptographic error (e.g. MAC verification failure, invalid KDF params).
    #[error("Cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    /// Failed to unlock any key slot with the provided credentials.
    #[error("Invalid master credentials: no key slot unlocked")]
    InvalidCredentials,

    /// AAD mismatch or key slot tampering (e.g. slot swapping attack).
    #[error("Slot tampering detected: slot position does not match authenticated AAD")]
    SlotTamperingDetected,

    /// Payload data exceeds the allocated fixed extent capacity for this vault.
    #[error("Payload size {required} bytes exceeds fixed extent capacity of {capacity} bytes")]
    ExtentCapacityExceeded {
        /// Required byte size including AEAD envelope.
        required: usize,
        /// Fixed byte cap for this vault extent.
        capacity: usize,
    },

    /// Vault was modified by another concurrent process.
    #[error("Concurrent modification detected: vault file was modified by another process")]
    ConcurrentModification,

    /// Corrupted container structure or invalid record size.
    #[error("Corrupted container format: {0}")]
    CorruptedContainer(String),

    /// File I/O error.
    #[error("Disk I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Atomic replace/rename failure.
    #[error("Atomic vault persistence failed: {0}")]
    AtomicWriteFailed(String),
}
