//! Payload extent packing, 64 KiB block padding, and authenticated AEAD decryption.

use crate::{
    constants::{HEADER_SIZE, PADDING_BLOCK_SIZE, PAYLOAD_AAD_LEN},
    error::FormatError,
    slot::DecryptedSlotData,
};
use rand_core::{OsRng, RngCore};
use vault_crypto::{decrypt_xchacha20poly1305, derive_payload_key, encrypt_xchacha20poly1305};
use zeroize::Zeroizing;

/// Inner payload version number.
const PAYLOAD_INNER_VERSION: u16 = 1;

/// Overhead of nonce (24B) + inner header (10B) + Poly1305 tag (16B) = 50 bytes.
pub(crate) const PAYLOAD_OVERHEAD: usize = 24 + 2 + 8 + 16;

/// Constructs Payload Associated Data (AAD):
/// `AAD_payload = FileHeader[0..128] || slot_index (2) || offset (8) || cap (8) || flags (4)` = 150 bytes.
#[must_use]
pub fn build_payload_aad(
    header_bytes: &[u8; HEADER_SIZE],
    slot_index: u16,
    slot_data: &DecryptedSlotData,
) -> [u8; PAYLOAD_AAD_LEN] {
    let mut aad = [0u8; PAYLOAD_AAD_LEN];
    aad[0..HEADER_SIZE].copy_from_slice(header_bytes);
    aad[128..130].copy_from_slice(&slot_index.to_le_bytes());
    aad[130..138].copy_from_slice(&slot_data.extent_offset.to_le_bytes());
    aad[138..146].copy_from_slice(&slot_data.extent_capacity.to_le_bytes());
    aad[146..150].copy_from_slice(&slot_data.slot_flags.to_le_bytes());
    aad
}

/// Computes the padded extent byte size on disk.
///
/// # Arguments
/// - `plain_len`: Byte size of the unpadded plaintext.
/// - `extent_capacity`: Byte cap from slot (0 = auto-grow in 64 KiB multiples).
///
/// # Errors
/// Returns `FormatError::ExtentCapacityExceeded` if plaintext exceeds the fixed cap.
pub fn calculate_extent_size(plain_len: usize, extent_capacity: u64) -> Result<usize, FormatError> {
    let min_required = plain_len
        .checked_add(PAYLOAD_OVERHEAD)
        .ok_or_else(|| FormatError::CorruptedContainer("Payload length overflow".to_string()))?;

    if extent_capacity > 0 {
        let cap = usize::try_from(extent_capacity).map_err(|_| {
            FormatError::CorruptedContainer("Extent capacity exceeds platform usize".to_string())
        })?;
        if min_required > cap {
            return Err(FormatError::ExtentCapacityExceeded {
                required: min_required,
                capacity: cap,
            });
        }
        Ok(cap)
    } else {
        // Auto-grow to next 64 KiB boundary
        let remainder = min_required % PADDING_BLOCK_SIZE;
        let pad = if remainder == 0 {
            0
        } else {
            PADDING_BLOCK_SIZE - remainder
        };
        min_required.checked_add(pad).ok_or_else(|| {
            FormatError::CorruptedContainer("Padded extent size overflow".to_string())
        })
    }
}

/// Packs and encrypts a plaintext payload into a padded extent buffer.
///
/// # Arguments
/// - `plaintext`: Serialized vault data to encrypt.
/// - `slot_data`: Decrypted slot parameters containing VEK and extent limits.
/// - `header_bytes`: 128-byte file header.
/// - `slot_index`: Physical position index (0..3) in the key slots table.
///
/// # Returns
/// Padded encrypted extent bytes ready for direct on-disk persistence.
///
/// # Errors
/// Returns `FormatError` on encryption failure or capacity violation.
pub fn pack_payload_extent(
    plaintext: &[u8],
    slot_data: &DecryptedSlotData,
    header_bytes: &[u8; HEADER_SIZE],
    slot_index: u16,
) -> Result<Vec<u8>, FormatError> {
    let target_extent_size = calculate_extent_size(plaintext.len(), slot_data.extent_capacity)?;

    // Nonce (24B) + CiphertextAndTag (target_extent_size - 24)
    let inner_target_len = target_extent_size - 24 - 16; // minus nonce and tag
    let pad_len = inner_target_len - (2 + 8 + plaintext.len());

    let mut inner_plaintext = Zeroizing::new(vec![0u8; inner_target_len]);
    inner_plaintext[0..2].copy_from_slice(&PAYLOAD_INNER_VERSION.to_le_bytes());
    let plain_len_u64 = plaintext.len() as u64;
    inner_plaintext[2..10].copy_from_slice(&plain_len_u64.to_le_bytes());
    inner_plaintext[10..10 + plaintext.len()].copy_from_slice(plaintext);

    // Fill trailing padding with CSPRNG noise
    if pad_len > 0 {
        OsRng.fill_bytes(&mut inner_plaintext[10 + plaintext.len()..]);
    }

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let k_payload = derive_payload_key(&slot_data.vek);
    let aad = build_payload_aad(header_bytes, slot_index, slot_data);

    let ciphertext_and_tag =
        encrypt_xchacha20poly1305(&k_payload, &nonce, inner_plaintext.as_slice(), &aad)?;

    let mut extent = Vec::with_capacity(target_extent_size);
    extent.extend_from_slice(&nonce);
    extent.extend_from_slice(&ciphertext_and_tag);

    debug_assert_eq!(extent.len(), target_extent_size);
    Ok(extent)
}

/// Decrypts and unpacks a payload extent from raw bytes.
///
/// # Arguments
/// - `raw_extent`: Encrypted extent bytes read from disk.
/// - `slot_data`: Decrypted slot parameters containing VEK and extent limits.
/// - `header_bytes`: 128-byte file header.
/// - `slot_index`: Physical position index (0..3).
///
/// # Returns
/// Decrypted unpadded plaintext bytes wrapped in `Zeroizing<Vec<u8>>`.
///
/// # Errors
/// Returns `FormatError` if AEAD tag fails, AAD mismatches, or length is invalid.
pub fn unpack_payload_extent(
    raw_extent: &[u8],
    slot_data: &DecryptedSlotData,
    header_bytes: &[u8; HEADER_SIZE],
    slot_index: u16,
) -> Result<Zeroizing<Vec<u8>>, FormatError> {
    if raw_extent.len() < PAYLOAD_OVERHEAD {
        return Err(FormatError::CorruptedContainer(
            "Payload extent is smaller than minimum AEAD envelope size".to_string(),
        ));
    }

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&raw_extent[0..24]);
    let ciphertext_and_tag = &raw_extent[24..];

    let k_payload = derive_payload_key(&slot_data.vek);
    let aad = build_payload_aad(header_bytes, slot_index, slot_data);

    let decrypted = decrypt_xchacha20poly1305(&k_payload, &nonce, ciphertext_and_tag, &aad)?;

    if decrypted.len() < 10 {
        return Err(FormatError::CorruptedContainer(
            "Decrypted payload inner header is truncated".to_string(),
        ));
    }

    let inner_version = u16::from_le_bytes([decrypted[0], decrypted[1]]);
    if inner_version != PAYLOAD_INNER_VERSION {
        return Err(FormatError::UnsupportedVersion(inner_version));
    }

    let plain_len_u64 = u64::from_le_bytes([
        decrypted[2],
        decrypted[3],
        decrypted[4],
        decrypted[5],
        decrypted[6],
        decrypted[7],
        decrypted[8],
        decrypted[9],
    ]);

    let plain_len = usize::try_from(plain_len_u64).map_err(|_| {
        FormatError::CorruptedContainer("Plaintext length exceeds platform usize".to_string())
    })?;

    if plain_len > decrypted.len() - 10 {
        return Err(FormatError::CorruptedContainer(
            "Plaintext length exceeds decrypted envelope bounds".to_string(),
        ));
    }

    let plaintext = decrypted[10..10 + plain_len].to_vec();
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_payload_extent_roundtrip_auto_grow() {
        let slot_data = DecryptedSlotData::new_random(4096, 0, 0x01);
        let header_bytes = [0xAAu8; HEADER_SIZE];
        let slot_index = 0u16;
        let plaintext = b"Hello ARCA universal vault contents!";

        let extent = pack_payload_extent(plaintext, &slot_data, &header_bytes, slot_index).unwrap();

        // Must be padded to exactly 64 KiB
        assert_eq!(extent.len(), PADDING_BLOCK_SIZE);

        let unpacked =
            unpack_payload_extent(&extent, &slot_data, &header_bytes, slot_index).unwrap();
        assert_eq!(unpacked.as_slice(), plaintext);
    }

    #[test]
    fn test_payload_extent_roundtrip_fixed_cap() {
        let cap = 131_072; // 128 KiB cap
        let slot_data = DecryptedSlotData::new_random(4096, cap, 0x02);
        let header_bytes = [0xBBu8; HEADER_SIZE];
        let slot_index = 1u16;
        let plaintext = b"Hidden vault secret notes";

        let extent = pack_payload_extent(plaintext, &slot_data, &header_bytes, slot_index).unwrap();

        assert_eq!(extent.len(), cap as usize);

        let unpacked =
            unpack_payload_extent(&extent, &slot_data, &header_bytes, slot_index).unwrap();
        assert_eq!(unpacked.as_slice(), plaintext);
    }

    #[test]
    fn test_payload_extent_capacity_exceeded_error() {
        let small_cap = 64; // Too small for PAYLOAD_OVERHEAD (50 bytes) + message
        let slot_data = DecryptedSlotData::new_random(4096, small_cap, 0x01);
        let header_bytes = [0xCCu8; HEADER_SIZE];
        let slot_index = 0u16;
        let plaintext = vec![0x42u8; 100]; // 100 bytes + 50 overhead = 150 > 64

        let err =
            pack_payload_extent(&plaintext, &slot_data, &header_bytes, slot_index).unwrap_err();
        assert!(matches!(err, FormatError::ExtentCapacityExceeded { .. }));
    }
}
