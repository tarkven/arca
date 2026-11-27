//! `vault-crypto`: Pure, audited cryptographic routines for ARCA.
//!
//! # Invariants
//! - `#![forbid(unsafe_code)]` is strictly enforced.
//! - ZERO I/O: No filesystem operations, no network sockets, no environment reads.
//! - All cryptographic material is wrapped in `Zeroizing` and scrubbed on drop.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod composite_key;
pub mod error;
pub mod kdf;
pub mod subkeys;

#[cfg(test)]
mod test_vectors;

pub use aead::{decrypt_xchacha20poly1305, encrypt_xchacha20poly1305, NONCE_SIZE, TAG_SIZE};
pub use composite_key::derive_composite_key;
pub use error::CryptoError;
pub use kdf::{benchmark_kdf_profiles, derive_kek, KdfBenchmarkResult, KdfParams};
pub use subkeys::{derive_attachment_key, derive_index_key, derive_payload_key};
