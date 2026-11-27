//! File Header descriptor (128 bytes) implementation.

use crate::{
    constants::{FORMAT_VERSION, HEADER_SIZE, MAGIC_BYTES, NUM_SLOTS, SLOT_SIZE},
    error::FormatError,
};
use rand_core::{OsRng, RngCore};
use vault_crypto::KdfParams;

/// Parsed container header descriptor (128 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    /// Format version (sole version field).
    pub version: u16,
    /// Header flags bitfield.
    pub flags: u16,
    /// KDF algorithm ID (0x0001 = Argon2id).
    pub kdf_algorithm: u16,
    /// Argon2id iterations (t_cost).
    pub kdf_iterations: u32,
    /// Argon2id memory cost in KiB (m_cost).
    pub kdf_memory_kib: u32,
    /// Argon2id parallelism / lanes (p_cost).
    pub kdf_parallelism: u32,
    /// Container-wide master salt (32 bytes).
    pub master_salt: [u8; 32],
    /// Number of key slots (fixed at 4).
    pub num_slots: u16,
    /// Size of each key slot in bytes (fixed at 256).
    pub slot_size: u16,
    /// Reserved bytes for future expansion (CSPRNG random noise).
    pub reserved: [u8; 66],
}

impl FileHeader {
    /// Constructs a fresh file header with random master salt and CSPRNG noise.
    #[must_use]
    pub fn new(kdf_params: &KdfParams, flags: u16) -> Self {
        let mut master_salt = [0u8; 32];
        let mut reserved = [0u8; 66];
        OsRng.fill_bytes(&mut master_salt);
        OsRng.fill_bytes(&mut reserved);

        Self {
            version: FORMAT_VERSION,
            flags,
            kdf_algorithm: 0x0001,
            kdf_iterations: kdf_params.iterations,
            kdf_memory_kib: kdf_params.memory_kib,
            kdf_parallelism: kdf_params.parallelism,
            master_salt,
            num_slots: NUM_SLOTS as u16,
            slot_size: SLOT_SIZE as u16,
            reserved,
        }
    }

    /// Serializes the file header into exactly 128 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(MAGIC_BYTES);
        bytes[8..10].copy_from_slice(&self.version.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.flags.to_le_bytes());
        bytes[12..14].copy_from_slice(&self.kdf_algorithm.to_le_bytes());
        bytes[14..18].copy_from_slice(&self.kdf_iterations.to_le_bytes());
        bytes[18..22].copy_from_slice(&self.kdf_memory_kib.to_le_bytes());
        bytes[22..26].copy_from_slice(&self.kdf_parallelism.to_le_bytes());
        bytes[26..58].copy_from_slice(&self.master_salt);
        bytes[58..60].copy_from_slice(&self.num_slots.to_le_bytes());
        bytes[60..62].copy_from_slice(&self.slot_size.to_le_bytes());
        bytes[62..128].copy_from_slice(&self.reserved);
        bytes
    }

    /// Deserializes a file header from a 128-byte slice.
    ///
    /// # Errors
    /// Returns `FormatError::InvalidMagic` if magic bytes don't match or
    /// `FormatError::UnsupportedVersion` if version > FORMAT_VERSION.
    pub fn from_bytes(bytes: &[u8; HEADER_SIZE]) -> Result<Self, FormatError> {
        if &bytes[0..8] != MAGIC_BYTES {
            return Err(FormatError::InvalidMagic);
        }

        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }

        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        let kdf_algorithm = u16::from_le_bytes([bytes[12], bytes[13]]);
        let kdf_iterations = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        let kdf_memory_kib = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
        let kdf_parallelism = u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);

        // DoS protection: reject insane or corrupted KDF parameters immediately
        if !(1024..=1024 * 1024).contains(&kdf_memory_kib) {
            return Err(FormatError::CorruptedContainer(format!(
                "KDF memory cost out of valid range: {} KiB",
                kdf_memory_kib
            )));
        }
        if !(1..=50).contains(&kdf_iterations) {
            return Err(FormatError::CorruptedContainer(format!(
                "KDF iterations out of valid range: {}",
                kdf_iterations
            )));
        }
        if !(1..=32).contains(&kdf_parallelism) {
            return Err(FormatError::CorruptedContainer(format!(
                "KDF parallelism out of valid range: {}",
                kdf_parallelism
            )));
        }

        let mut master_salt = [0u8; 32];
        master_salt.copy_from_slice(&bytes[26..58]);

        let num_slots = u16::from_le_bytes([bytes[58], bytes[59]]);
        let slot_size = u16::from_le_bytes([bytes[60], bytes[61]]);

        let mut reserved = [0u8; 66];
        reserved.copy_from_slice(&bytes[62..128]);

        Ok(Self {
            version,
            flags,
            kdf_algorithm,
            kdf_iterations,
            kdf_memory_kib,
            kdf_parallelism,
            master_salt,
            num_slots,
            slot_size,
            reserved,
        })
    }

    /// Returns the parsed `KdfParams`.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        KdfParams {
            iterations: self.kdf_iterations,
            memory_kib: self.kdf_memory_kib,
            parallelism: self.kdf_parallelism,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_roundtrip() {
        let params = KdfParams::test_params();
        let header = FileHeader::new(&params, 0x0001);
        let bytes = header.to_bytes();
        let parsed = FileHeader::from_bytes(&bytes).unwrap();
        assert_eq!(header, parsed);
    }

    #[test]
    fn test_header_invalid_magic() {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(b"BADMAGIC");
        let err = FileHeader::from_bytes(&bytes).unwrap_err();
        assert!(matches!(err, FormatError::InvalidMagic));
    }
}
