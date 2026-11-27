//! `vault-sync`: Conflict-free delta merging and peer-to-peer sync engine for ARCA.
//!
//! Provides deterministic offline vault merging with zero-data-loss conflict resolution,
//! tombstone tracking for permanent deletions, and ephemeral peer-to-peer sync over
//! local networks with X25519 DH, SAS verification, and XChaCha20-Poly1305 framing.

#![warn(missing_docs)]

/// Error types for synchronization operations.
pub mod error;
/// Offline deterministic document merging.
pub mod merge;
/// Direct peer-to-peer ephemeral synchronization.
pub mod p2p;

pub use error::SyncError;
pub use merge::{item_content_hash, merge_documents, MergeReport};
pub use p2p::{pull_sync, serve_sync_connection, SyncTicket, SyncTransport};

/// Sync protocol version.
pub const SYNC_PROTOCOL_VERSION: u16 = 1;
