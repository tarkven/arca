//! Binary container layout constants for the ARCA `.vlt` specification v1.

/// Magic ASCII bytes identifying an ARCA container file: `b"ARCAVLT\0"`
pub const MAGIC_BYTES: &[u8; 8] = b"ARCAVLT\0";

/// Canonical container specification version.
pub const FORMAT_VERSION: u16 = 1;

/// Fixed byte size of the initial file header descriptor.
pub const HEADER_SIZE: usize = 128;

/// Fixed byte size of each key slot record.
pub const SLOT_SIZE: usize = 256;

/// Total number of indistinguishable key slots in the container header table.
pub const NUM_SLOTS: usize = 4;

/// Combined size of all key slots (4 * 256 = 1024 bytes).
pub const SLOTS_TABLE_SIZE: usize = NUM_SLOTS * SLOT_SIZE;

/// Total size of the container header region (aligned to 4 KiB native sector boundary).
pub const TOTAL_HEADER_REGION: usize = 4096;

/// Random alignment padding bytes between the key slots and the payload region (2944 bytes).
pub const HEADER_ALIGN_PADDING: usize = TOTAL_HEADER_REGION - HEADER_SIZE - SLOTS_TABLE_SIZE;

/// Block padding boundary for encrypted payload extents (64 KiB = 65,536 bytes).
pub const PADDING_BLOCK_SIZE: usize = 65_536;

/// Decrypted slot data plaintext size in bytes.
pub const SLOT_DATA_PLAIN_LEN: usize = 64;

/// Key Slot Associated Data (AAD) size: `Header (128) + slot_index (2)` = 130 bytes.
pub const SLOT_AAD_LEN: usize = HEADER_SIZE + 2;

/// Payload Associated Data (AAD) size: `Header (128) + slot_index (2) + offset (8) + cap (8) + flags (4)` = 150 bytes.
pub const PAYLOAD_AAD_LEN: usize = HEADER_SIZE + 2 + 8 + 8 + 4;

/// Slot flag: Primary vault.
pub const FLAG_PRIMARY: u32 = 0x0001;

/// Slot flag: Hidden / Duress vault.
pub const FLAG_HIDDEN: u32 = 0x0002;
