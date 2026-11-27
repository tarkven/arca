//! Key Slot definitions and multi-slot indistinguishability engine.

use crate::{
    constants::{HEADER_SIZE, SLOT_AAD_LEN, SLOT_DATA_PLAIN_LEN, SLOT_SIZE},
    error::FormatError,
};
use rand_core::{OsRng, RngCore};
use vault_crypto::{decrypt_xchacha20poly1305, encrypt_xchacha20poly1305};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Decrypted Slot Data payload (exact 64 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedSlotData {
    /// 256-bit Vault Master Encryption Key (VEK).
    pub vek: [u8; 32],
    /// Byte offset in container file where this vault's encrypted extent begins.
    pub extent_offset: u64,
    /// Maximum byte capacity for this extent (0 = auto-grow, >0 = fixed cap).
    pub extent_capacity: u64,
    /// Slot flags (e.g. 0x01 = primary, 0x02 = hidden/duress).
    pub slot_flags: u32,
    /// Reserved bytes for future expansion.
    pub reserved: [u8; 12],
}

impl std::fmt::Debug for DecryptedSlotData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedSlotData")
            .field("vek", &"[REDACTED]")
            .field("extent_offset", &self.extent_offset)
            .field("extent_capacity", &self.extent_capacity)
            .field("slot_flags", &self.slot_flags)
            .finish()
    }
}

impl DecryptedSlotData {
    /// Constructs a new `DecryptedSlotData` with a fresh random VEK.
    #[must_use]
    pub fn new_random(extent_offset: u64, extent_capacity: u64, slot_flags: u32) -> Self {
        let mut vek = [0u8; 32];
        OsRng.fill_bytes(&mut vek);
        Self {
            vek,
            extent_offset,
            extent_capacity,
            slot_flags,
            reserved: [0u8; 12],
        }
    }

    /// Serializes the decrypted slot data into 64 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SLOT_DATA_PLAIN_LEN]> {
        let mut bytes = Zeroizing::new([0u8; SLOT_DATA_PLAIN_LEN]);
        bytes[0..32].copy_from_slice(&self.vek);
        bytes[32..40].copy_from_slice(&self.extent_offset.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.extent_capacity.to_le_bytes());
        bytes[48..52].copy_from_slice(&self.slot_flags.to_le_bytes());
        bytes[52..64].copy_from_slice(&self.reserved);
        bytes
    }

    /// Deserializes decrypted slot data from a 64-byte slice.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SLOT_DATA_PLAIN_LEN]) -> Self {
        let mut vek = [0u8; 32];
        vek.copy_from_slice(&bytes[0..32]);
        let extent_offset = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        let extent_capacity = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        let slot_flags = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[52..64]);

        Self {
            vek,
            extent_offset,
            extent_capacity,
            slot_flags,
            reserved,
        }
    }
}

/// Constructs Key Slot Associated Data (AAD):
/// `AAD_slot = FileHeader[0..128] || slot_index (u16 LE)` (130 bytes).
#[must_use]
pub fn build_slot_aad(header_bytes: &[u8; HEADER_SIZE], slot_index: u16) -> [u8; SLOT_AAD_LEN] {
    let mut aad = [0u8; SLOT_AAD_LEN];
    aad[0..HEADER_SIZE].copy_from_slice(header_bytes);
    aad[HEADER_SIZE..SLOT_AAD_LEN].copy_from_slice(&slot_index.to_le_bytes());
    aad
}

/// Generates a 256-byte unallocated slot record filled entirely with CSPRNG noise.
///
/// Indistinguishable from an active encrypted slot under IND-CCA2 security.
#[must_use]
pub fn create_random_slot() -> [u8; SLOT_SIZE] {
    let mut bytes = [0u8; SLOT_SIZE];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Encrypts `DecryptedSlotData` into a 256-byte Key Slot Record.
///
/// # Arguments
/// - `slot_data`: Sensitive decrypted slot structure.
/// - `kek`: 32-byte Key Encryption Key derived from user credentials via Argon2id.
/// - `salt`: 32-byte slot-specific salt.
/// - `header_bytes`: 128-byte file header bytes.
/// - `slot_index`: Physical position index (0..3) in the key slots table.
///
/// # Errors
/// Returns `FormatError::Crypto` if AEAD encryption fails.
pub fn encrypt_slot(
    slot_data: &DecryptedSlotData,
    kek: &[u8; 32],
    salt: &[u8; 32],
    header_bytes: &[u8; HEADER_SIZE],
    slot_index: u16,
) -> Result<[u8; SLOT_SIZE], FormatError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let aad = build_slot_aad(header_bytes, slot_index);
    let plain_slot_bytes = slot_data.to_bytes();
    let ciphertext_and_tag =
        encrypt_xchacha20poly1305(kek, &nonce, plain_slot_bytes.as_slice(), &aad)?;

    let mut record = [0u8; SLOT_SIZE];
    // 0x00..0x1F: Salt (32B)
    record[0..32].copy_from_slice(salt);
    // 0x20..0x37: Nonce (24B)
    record[32..56].copy_from_slice(&nonce);
    // 0x38..0x87: Ciphertext (64B) + Tag (16B) = 80B
    record[56..136].copy_from_slice(&ciphertext_and_tag);
    // 0x88..0xFF: Random padding (120B)
    OsRng.fill_bytes(&mut record[136..256]);

    Ok(record)
}

/// Attempts to decrypt a 256-byte Key Slot Record using the derived KEK.
///
/// # Arguments
/// - `record`: 256-byte on-disk slot record.
/// - `kek`: 32-byte derived KEK.
/// - `header_bytes`: 128-byte file header.
/// - `slot_index`: Physical position index (0..3) being unlocked.
///
/// # Errors
/// Returns `FormatError::InvalidCredentials` if MAC verification fails (which is
/// the expected outcome for unused slots or incorrect passphrases).
pub fn try_decrypt_slot(
    record: &[u8; SLOT_SIZE],
    kek: &[u8; 32],
    header_bytes: &[u8; HEADER_SIZE],
    slot_index: u16,
) -> Result<DecryptedSlotData, FormatError> {
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&record[32..56]);

    let ciphertext_and_tag = &record[56..136];
    let aad = build_slot_aad(header_bytes, slot_index);

    let decrypted = decrypt_xchacha20poly1305(kek, &nonce, ciphertext_and_tag, &aad)
        .map_err(|_| FormatError::InvalidCredentials)?;

    if decrypted.len() != SLOT_DATA_PLAIN_LEN {
        return Err(FormatError::CorruptedContainer(
            "Decrypted slot data length mismatch".to_string(),
        ));
    }

    let mut plain_bytes = [0u8; SLOT_DATA_PLAIN_LEN];
    plain_bytes.copy_from_slice(&decrypted);
    Ok(DecryptedSlotData::from_bytes(&plain_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slot_encryption_and_decryption_roundtrip() {
        let slot_data = DecryptedSlotData::new_random(4096, 0, 0x01);
        let kek = [0x55u8; 32];
        let salt = [0x66u8; 32];
        let header_bytes = [0x77u8; HEADER_SIZE];
        let slot_index = 0u16;

        let record = encrypt_slot(&slot_data, &kek, &salt, &header_bytes, slot_index).unwrap();
        let decrypted = try_decrypt_slot(&record, &kek, &header_bytes, slot_index).unwrap();

        assert_eq!(slot_data.vek, decrypted.vek);
        assert_eq!(slot_data.extent_offset, decrypted.extent_offset);
        assert_eq!(slot_data.extent_capacity, decrypted.extent_capacity);
        assert_eq!(slot_data.slot_flags, decrypted.slot_flags);
    }

    #[test]
    fn test_slot_swapping_fails_aad_verification() {
        let slot_data = DecryptedSlotData::new_random(4096, 0, 0x01);
        let kek = [0x55u8; 32];
        let salt = [0x66u8; 32];
        let header_bytes = [0x77u8; HEADER_SIZE];

        // Encrypt at slot index 0
        let record = encrypt_slot(&slot_data, &kek, &salt, &header_bytes, 0).unwrap();

        // Attempt to decrypt as slot index 1 (slot swap attack)
        let err = try_decrypt_slot(&record, &kek, &header_bytes, 1).unwrap_err();
        assert!(matches!(err, FormatError::InvalidCredentials));
    }
}
