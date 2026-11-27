//! `vault-format`: Binary container format (.vlt), multi-slot header, padding, and atomic I/O.
//!
//! Implements the ARCA container specification v1.

#![warn(missing_docs)]

pub mod atomic;
pub mod constants;
pub mod container;
pub mod error;
pub mod header;
pub mod memlock;
pub mod payload;
pub mod slot;

pub use atomic::atomic_write_vault;
pub use container::{UnlockedVault, VaultContainer};
pub use error::FormatError;
pub use header::FileHeader;
pub use memlock::{lock_memory, unlock_memory, MemoryGuardedBuffer};
pub use payload::{pack_payload_extent, unpack_payload_extent};
pub use slot::DecryptedSlotData;
